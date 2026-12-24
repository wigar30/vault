package httpadapter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"google.golang.org/protobuf/proto"

	"vault/internal/domain"
	vaultv1 "vault/internal/infra/gen/proto/vault/v1"
	"vault/internal/usecase"
)

type httpMemStore struct {
	meta     *domain.VaultMeta
	passkeys map[string]domain.PasskeyCredential
	pin      *domain.PinCredential
	sessions map[string]domain.AuthSession
	records  map[string]domain.VaultRecord
	syncSeq  int64

	getMetaErr error
	pullRows   []domain.VaultRecord
}

func newHttpMemStore() *httpMemStore {
	return &httpMemStore{
		passkeys: make(map[string]domain.PasskeyCredential),
		sessions: make(map[string]domain.AuthSession),
		records:  make(map[string]domain.VaultRecord),
	}
}

func (s *httpMemStore) GetMeta(context.Context) (*domain.VaultMeta, error) {
	if s.getMetaErr != nil {
		return nil, s.getMetaErr
	}
	if s.meta == nil {
		return nil, domain.ErrNotBootstrapped
	}
	cp := *s.meta
	return &cp, nil
}
func (s *httpMemStore) CreateMeta(_ context.Context, m domain.VaultMeta) error {
	if s.meta != nil {
		return domain.ErrAlreadyBootstrapped
	}
	cp := m
	s.meta = &cp
	return nil
}
func (s *httpMemStore) UpdateLatestSyncVersion(_ context.Context, sv int64) error {
	if s.meta != nil && sv > s.meta.LatestSyncVersion {
		s.meta.LatestSyncVersion = sv
	}
	return nil
}
func (s *httpMemStore) AdvanceTombstoneFloor(_ context.Context, f int64) error {
	if s.meta != nil && f > s.meta.TombstoneFloor {
		s.meta.TombstoneFloor = f
	}
	return nil
}
func (s *httpMemStore) ListHints(context.Context) ([]domain.PasskeyHint, error) {
	var out []domain.PasskeyHint
	for _, p := range s.passkeys {
		out = append(out, domain.PasskeyHint{CredentialID: p.CredentialID, PrfSalt: p.PrfSalt})
	}
	return out, nil
}
func (s *httpMemStore) GetByCredentialID(_ context.Context, id []byte) (*domain.PasskeyCredential, error) {
	c, ok := s.passkeys[string(id)]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := c
	return &cp, nil
}
func (s *httpMemStore) Save(_ context.Context, c domain.PasskeyCredential) error {
	s.passkeys[string(c.CredentialID)] = c
	return nil
}
func (s *httpMemStore) Get(context.Context) (*domain.PinCredential, error) {
	if s.pin == nil {
		return nil, domain.ErrNotFound
	}
	cp := *s.pin
	return &cp, nil
}
func (s *httpMemStore) GetForUpdate(ctx context.Context) (*domain.PinCredential, error) {
	return s.Get(ctx)
}
func (s *httpMemStore) Upsert(_ context.Context, c domain.PinCredential) error {
	cp := c
	s.pin = &cp
	return nil
}
func (s *httpMemStore) UpdateFailedAttempts(_ context.Context, a int32, t time.Time) error {
	if s.pin == nil {
		return domain.ErrNotFound
	}
	s.pin.FailedAttempts = a
	s.pin.UpdatedAt = t
	return nil
}
func (s *httpMemStore) Delete(context.Context) error {
	s.pin = nil
	return nil
}
func (s *httpMemStore) Create(_ context.Context, sess domain.AuthSession) error {
	s.sessions[string(sess.TokenHash)] = sess
	return nil
}
func (s *httpMemStore) GetActive(_ context.Context, hash []byte, now time.Time) (*domain.AuthSession, error) {
	sess, ok := s.sessions[string(hash)]
	if !ok || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
		return nil, domain.ErrUnauthorized
	}
	cp := sess
	return &cp, nil
}
func (s *httpMemStore) Revoke(_ context.Context, hash []byte, t time.Time) (bool, error) {
	sess, ok := s.sessions[string(hash)]
	if !ok {
		return false, nil
	}
	sess.RevokedAt = &t
	s.sessions[string(hash)] = sess
	return true, nil
}
func (s *httpMemStore) RevokeAll(_ context.Context, t time.Time) error {
	for k, sess := range s.sessions {
		if sess.RevokedAt == nil {
			cp := t
			sess.RevokedAt = &cp
			s.sessions[k] = sess
		}
	}
	return nil
}
func (s *httpMemStore) AcquireSyncWriteLock(context.Context) error { return nil }
func (s *httpMemStore) NextSyncVersion(context.Context) (int64, error) {
	s.syncSeq++
	return s.syncSeq, nil
}
func (s *httpMemStore) GetRecordByID(_ context.Context, id string) (*domain.VaultRecord, error) {
	r, ok := s.records[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := r
	return &cp, nil
}
func (s *httpMemStore) InsertRecord(_ context.Context, r domain.VaultRecord) error {
	s.records[r.ID] = r
	return nil
}
func (s *httpMemStore) UpdateRecord(_ context.Context, r domain.VaultRecord) error {
	s.records[r.ID] = r
	return nil
}
func (s *httpMemStore) PullRecords(context.Context, domain.PullParams, int) ([]domain.VaultRecord, error) {
	return s.pullRows, nil
}
func (s *httpMemStore) PruneExpiredTombstones(context.Context, time.Time) (int64, int64, error) {
	return 0, 0, nil
}

type httpMemTx struct{ s *httpMemStore }

func (t *httpMemTx) repos() domain.TxRepos {
	return domain.TxRepos{Vault: t.s, Passkeys: t.s, Pin: t.s, Sessions: t.s, Sync: t.s}
}
func (t *httpMemTx) WithinTx(ctx context.Context, fn func(context.Context, domain.TxRepos) error) error {
	return fn(ctx, t.repos())
}
func (t *httpMemTx) WithinReadOnlyRepeatableReadTx(ctx context.Context, fn func(context.Context, domain.TxRepos) error) error {
	return fn(ctx, t.repos())
}

func newTestApp(store *httpMemStore, authMax, syncMax int) *fiber.App {
	tx := &httpMemTx{s: store}
	return NewApp(RouterDeps{
		CORSAllowedOrigins: " http://localhost:5173 , , https://vault.example.com ",
		AuthRateLimitMax:   authMax,
		SyncRateLimitMax:   syncMax,
		Sessions:           store,
		VaultHandler: NewVaultHandler(
			usecase.NewGetMetaUsecase(store, store, store),
			usecase.NewBootstrapVaultUsecase(tx, "boot-secret", time.Hour),
		),
		AuthHandler: NewAuthHandler(
			usecase.NewAuthenticateUsecase(store, store, time.Hour),
			usecase.NewEnrollPasskeyUsecase(store),
			usecase.NewAuthenticatePrfUsecase(store, store, time.Hour),
			usecase.NewSetPinUsecase(store),
			usecase.NewAuthenticatePinUsecase(tx, time.Hour),
			usecase.NewLogoutUsecase(store),
		),
		SyncHandler: NewSyncHandler(
			usecase.NewPullDeltaUsecase(tx),
			usecase.NewPushMutationsUsecase(tx),
		),
	})
}

func doProto(t *testing.T, app *fiber.App, method, path string, raw []byte, ct string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, body)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("app.Test %s %s: %v", method, path, err)
	}
	out, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, out
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestWriteProtoErrorMappingsAndCodec(t *testing.T) {
	app := fiber.New()
	errMap := map[string]struct {
		err        error
		wantStatus int
		wantCode   vaultv1.ErrorCode
	}{
		"invalid":  {domain.ErrInvalidArgument, fiber.StatusBadRequest, vaultv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT},
		"unauth":   {domain.ErrUnauthorized, fiber.StatusUnauthorized, vaultv1.ErrorCode_ERROR_CODE_UNAUTHORIZED},
		"notboot":  {domain.ErrNotBootstrapped, fiber.StatusPreconditionFailed, vaultv1.ErrorCode_ERROR_CODE_NOT_BOOTSTRAPPED},
		"already":  {domain.ErrAlreadyBootstrapped, fiber.StatusConflict, vaultv1.ErrorCode_ERROR_CODE_ALREADY_BOOTSTRAPPED},
		"limited":  {domain.ErrRateLimited, fiber.StatusTooManyRequests, vaultv1.ErrorCode_ERROR_CODE_RATE_LIMITED},
		"reset":    {domain.ErrSyncResetRequired, fiber.StatusConflict, vaultv1.ErrorCode_ERROR_CODE_SYNC_RESET_REQUIRED},
		"pinwiped": {domain.ErrPinWiped, fiber.StatusUnauthorized, vaultv1.ErrorCode_ERROR_CODE_PIN_WIPED},
		"internal": {errors.New("boom"), fiber.StatusInternalServerError, vaultv1.ErrorCode_ERROR_CODE_INTERNAL},
	}
	for k, tc := range errMap {
		errVal := tc.err
		app.Get("/"+k, func(c fiber.Ctx) error {
			return WriteProtoError(c, errVal, 42)
		})
	}
	app.Post("/read", func(c fiber.Ctx) error {
		var req vaultv1.CreateSessionRequest
		if err := ReadProto(c, &req); err != nil {
			return WriteProtoError(c, err, 0)
		}
		return c.SendStatus(fiber.StatusOK)
	})

	for k, tc := range errMap {
		resp, body := doProto(t, app, http.MethodGet, "/"+k, nil, "", nil)
		if resp.StatusCode != tc.wantStatus {
			t.Fatalf("%s: expected %d, got %d", k, tc.wantStatus, resp.StatusCode)
		}
		var errResp vaultv1.ErrorResponse
		if err := proto.Unmarshal(body, &errResp); err != nil {
			t.Fatalf("%s: unmarshal error: %v", k, err)
		}
		if errResp.Code != tc.wantCode || errResp.RetryAfterSeconds != 42 {
			t.Fatalf("%s: unexpected error proto: %+v", k, &errResp)
		}
	}

	// ReadProto edge cases: wrong content-type, empty body, corrupt protobuf
	if resp, _ := doProto(t, app, http.MethodPost, "/read", []byte("{}"), "application/json", nil); resp.StatusCode != 400 {
		t.Fatalf("expected 400 for json content-type, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/read", nil, ContentTypeProtobuf, nil); resp.StatusCode != 200 {
		t.Fatalf("expected 200 for empty body, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/read", []byte{0xff, 0xff, 0xff}, ContentTypeProtobuf, nil); resp.StatusCode != 400 {
		t.Fatalf("expected 400 for corrupt proto, got %d", resp.StatusCode)
	}
}

func TestAllRoutesHandlersMiddlewaresAndRateLimit(t *testing.T) {
	store := newHttpMemStore()
	app := newTestApp(store, 100, 100)

	// Healthz + security headers
	resp, _ := doProto(t, app, http.MethodGet, "/healthz", nil, "", nil)
	if resp.StatusCode != 200 || resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected healthz response: %d headers=%+v", resp.StatusCode, resp.Header)
	}

	// GetMeta unbootstrapped + DB error
	resp, body := doProto(t, app, http.MethodGet, "/api/v1/vault/meta", nil, "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 getMeta, got %d", resp.StatusCode)
	}
	var metaResp vaultv1.GetVaultMetaResponse
	_ = proto.Unmarshal(body, &metaResp)
	if metaResp.IsBootstrapped {
		t.Fatal("expected IsBootstrapped=false")
	}
	store.getMetaErr = errors.New("db err")
	if resp, _ := doProto(t, app, http.MethodGet, "/api/v1/vault/meta", nil, "", nil); resp.StatusCode != 500 {
		t.Fatalf("expected 500 on getMeta db err, got %d", resp.StatusCode)
	}
	store.getMetaErr = nil

	// Bootstrap bad proto, bad token, happy path
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/vault/bootstrap", []byte{0xff}, ContentTypeProtobuf, nil); resp.StatusCode != 400 {
		t.Fatalf("expected 400 bad bootstrap proto, got %d", resp.StatusCode)
	}
	authKey := bytes.Repeat([]byte{0x42}, 32)
	salt := bytes.Repeat([]byte{0x11}, 16)
	wrapped := bytes.Repeat([]byte{0x22}, 60)
	bootReq := &vaultv1.BootstrapVaultRequest{
		VaultId:           "01950f3c-4e1a-7b88-9c10-2a44f1234567",
		KdfParams:         &vaultv1.KdfParams{Algorithm: "argon2id", MemoryKib: 65536, Iterations: 3, Parallelism: 1},
		RecoverySalt:      salt,
		WrappedMkRecovery: wrapped,
		AuthKey:           authKey,
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/vault/bootstrap", mustMarshal(t, bootReq), ContentTypeProtobuf, map[string]string{"X-Bootstrap-Token": "wrong"}); resp.StatusCode != 401 {
		t.Fatalf("expected 401 bad bootstrap token, got %d", resp.StatusCode)
	}
	resp, body = doProto(t, app, http.MethodPost, "/api/v1/vault/bootstrap", mustMarshal(t, bootReq), ContentTypeProtobuf, map[string]string{"X-Bootstrap-Token": "boot-secret"})
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 bootstrap, got %d", resp.StatusCode)
	}
	var bootResp vaultv1.BootstrapVaultResponse
	_ = proto.Unmarshal(body, &bootResp)
	token := bootResp.SessionToken
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// Auth middleware error paths
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/logout", nil, "", nil); resp.StatusCode != 401 {
		t.Fatalf("expected 401 missing auth, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/logout", nil, "", map[string]string{"Authorization": "Basic abc"}); resp.StatusCode != 401 {
		t.Fatalf("expected 401 non-bearer auth, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/logout", nil, "", map[string]string{"Authorization": "Bearer unknown"}); resp.StatusCode != 401 {
		t.Fatalf("expected 401 unknown token, got %d", resp.StatusCode)
	}

	// CreateSession bad proto + error + ok
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/session", []byte{0xff}, ContentTypeProtobuf, nil); resp.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/session", mustMarshal(t, &vaultv1.CreateSessionRequest{AuthKey: bytes.Repeat([]byte{9}, 32)}), ContentTypeProtobuf, nil); resp.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/session", mustMarshal(t, &vaultv1.CreateSessionRequest{AuthKey: authKey}), ContentTypeProtobuf, nil); resp.StatusCode != 200 {
		t.Fatalf("expected 200 createSession, got %d", resp.StatusCode)
	}

	// EnrollPasskey + CreatePrfSession
	credID := []byte("cred-1")
	prfSalt := bytes.Repeat([]byte{0x21}, 32)
	prfKey := bytes.Repeat([]byte{0x31}, 32)
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/passkey/enroll", []byte{0xff}, ContentTypeProtobuf, authHdr); resp.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/passkey/enroll", mustMarshal(t, &vaultv1.EnrollPasskeyRequest{}), ContentTypeProtobuf, authHdr); resp.StatusCode != 400 {
		t.Fatalf("expected 400 validation, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/passkey/enroll", mustMarshal(t, &vaultv1.EnrollPasskeyRequest{
		CredentialId: credID, PrfSalt: prfSalt, WrappedMkPrf: wrapped, PrfAuthKey: prfKey, Label: "Mac",
	}), ContentTypeProtobuf, authHdr); resp.StatusCode != 200 {
		t.Fatalf("expected 200 enrollPasskey, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/session/prf", []byte{0xff}, ContentTypeProtobuf, nil); resp.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/session/prf", mustMarshal(t, &vaultv1.CreatePrfSessionRequest{CredentialId: credID, PrfAuthKey: bytes.Repeat([]byte{9}, 32)}), ContentTypeProtobuf, nil); resp.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/session/prf", mustMarshal(t, &vaultv1.CreatePrfSessionRequest{CredentialId: credID, PrfAuthKey: prfKey}), ContentTypeProtobuf, nil); resp.StatusCode != 200 {
		t.Fatalf("expected 200 prf session, got %d", resp.StatusCode)
	}

	// SetPin + CreatePinSession
	pinSalt := bytes.Repeat([]byte{0x41}, 16)
	pinKey := bytes.Repeat([]byte{0x51}, 32)
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/pin/set", []byte{0xff}, ContentTypeProtobuf, authHdr); resp.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/pin/set", mustMarshal(t, &vaultv1.SetPinRequest{}), ContentTypeProtobuf, authHdr); resp.StatusCode != 400 {
		t.Fatalf("expected 400 validation, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/pin/set", mustMarshal(t, &vaultv1.SetPinRequest{
		PinSalt: pinSalt, WrappedMkPin: wrapped, PinAuthKey: pinKey,
	}), ContentTypeProtobuf, authHdr); resp.StatusCode != 200 {
		t.Fatalf("expected 200 setPin, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/session/pin", []byte{0xff}, ContentTypeProtobuf, nil); resp.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/session/pin", mustMarshal(t, &vaultv1.CreatePinSessionRequest{PinAuthKey: bytes.Repeat([]byte{9}, 32)}), ContentTypeProtobuf, nil); resp.StatusCode != 401 {
		t.Fatalf("expected 401 wrong pin, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/auth/session/pin", mustMarshal(t, &vaultv1.CreatePinSessionRequest{PinAuthKey: pinKey}), ContentTypeProtobuf, nil); resp.StatusCode != 200 {
		t.Fatalf("expected 200 pin session, got %d", resp.StatusCode)
	}

	// GetMeta bootstrapped (with passkey hints + PIN)
	resp, body = doProto(t, app, http.MethodGet, "/api/v1/vault/meta", nil, "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 bootstrapped getMeta, got %d", resp.StatusCode)
	}
	_ = proto.Unmarshal(body, &metaResp)
	if !metaResp.IsBootstrapped || !metaResp.HasPin || len(metaResp.PasskeyHints) != 1 {
		t.Fatalf("unexpected bootstrapped meta: %+v", &metaResp)
	}

	// Sync Push (bad proto, validation error, create group + deleted record, conflict with ServerRecord)
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/sync/push", []byte{0xff}, ContentTypeProtobuf, authHdr); resp.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/sync/push", mustMarshal(t, &vaultv1.PushMutationsRequest{
		Mutations: []*vaultv1.SyncMutation{{Id: "bad"}},
	}), ContentTypeProtobuf, authHdr); resp.StatusCode != 400 {
		t.Fatalf("expected 400 validation, got %d", resp.StatusCode)
	}
	groupID := "01950f3c-4e1a-7b88-9c10-2a44f1234568"
	nonce := bytes.Repeat([]byte{1}, 12)
	ct := bytes.Repeat([]byte{2}, 20)
	resp, body = doProto(t, app, http.MethodPost, "/api/v1/sync/push", mustMarshal(t, &vaultv1.PushMutationsRequest{
		Mutations: []*vaultv1.SyncMutation{{
			Id: groupID, RecordType: vaultv1.RecordType_RECORD_TYPE_IDENTITY_GROUP,
			Nonce: nonce, Ciphertext: ct, BaseVersion: 0, IsDeleted: true,
		}},
	}), ContentTypeProtobuf, authHdr)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 push, got %d", resp.StatusCode)
	}
	var pushResp vaultv1.PushMutationsResponse
	_ = proto.Unmarshal(body, &pushResp)
	if len(pushResp.Applied) != 1 {
		t.Fatalf("expected 1 applied, got %+v", &pushResp)
	}
	// Conflict with ServerRecord
	resp, body = doProto(t, app, http.MethodPost, "/api/v1/sync/push", mustMarshal(t, &vaultv1.PushMutationsRequest{
		Mutations: []*vaultv1.SyncMutation{{
			Id: groupID, RecordType: vaultv1.RecordType_RECORD_TYPE_IDENTITY_GROUP,
			Nonce: nonce, Ciphertext: ct, BaseVersion: 0,
		}},
	}), ContentTypeProtobuf, authHdr)
	_ = proto.Unmarshal(body, &pushResp)
	if resp.StatusCode != 200 || len(pushResp.Conflicts) != 1 || pushResp.Conflicts[0].ServerRecord == nil {
		t.Fatalf("expected conflict with server record, got %d %+v", resp.StatusCode, &pushResp)
	}

	// Sync Pull (bad proto, reset required, happy path with deleted record)
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/sync/pull", []byte{0xff}, ContentTypeProtobuf, authHdr); resp.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	store.meta.TombstoneFloor = 5
	if resp, _ := doProto(t, app, http.MethodPost, "/api/v1/sync/pull", mustMarshal(t, &vaultv1.PullDeltaRequest{SinceSyncVersion: 2}), ContentTypeProtobuf, authHdr); resp.StatusCode != 409 {
		t.Fatalf("expected 409 sync reset, got %d", resp.StatusCode)
	}
	deleted := store.records[groupID]
	store.pullRows = []domain.VaultRecord{deleted}
	resp, body = doProto(t, app, http.MethodPost, "/api/v1/sync/pull", mustMarshal(t, &vaultv1.PullDeltaRequest{SinceSyncVersion: 0}), ContentTypeProtobuf, authHdr)
	var pullResp vaultv1.PullDeltaResponse
	_ = proto.Unmarshal(body, &pullResp)
	if resp.StatusCode != 200 || len(pullResp.Records) != 1 || pullResp.Records[0].DeletedAtUnix == 0 {
		t.Fatalf("expected 1 deleted record pulled, got %d %+v", resp.StatusCode, &pullResp)
	}

	// Logout
	resp, body = doProto(t, app, http.MethodPost, "/api/v1/auth/logout", nil, "", authHdr)
	var logoutResp vaultv1.LogoutResponse
	_ = proto.Unmarshal(body, &logoutResp)
	if resp.StatusCode != 200 || !logoutResp.Revoked {
		t.Fatalf("expected logout revoked=true, got %d %+v", resp.StatusCode, &logoutResp)
	}

	// RateLimitMiddleware defaults + 429 limit reached
	limitedApp := newTestApp(store, 0, 0)
	var hit429 bool
	for i := 0; i < 12; i++ {
		r, _ := doProto(t, limitedApp, http.MethodPost, "/api/v1/auth/session", mustMarshal(t, &vaultv1.CreateSessionRequest{AuthKey: bytes.Repeat([]byte{9}, 32)}), ContentTypeProtobuf, nil)
		if r.StatusCode == fiber.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatal("expected RateLimitMiddleware to return 429")
	}
}
