package httpadapter_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	httpadapter "vault/internal/adapter/http"
	"vault/internal/adapter/repo/postgres"
	"vault/internal/infra"
	vaultv1 "vault/internal/infra/gen/proto/vault/v1"
	"vault/internal/usecase"
)

func testDBURL() string {
	if u := os.Getenv("TEST_DATABASE_URL"); u != "" {
		return u
	}
	return "postgres://vault:vault_dev_password@localhost:5433/vault?sslmode=disable"
}

func truncateAll(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(ctx, `TRUNCATE TABLE vault_records, auth_sessions, passkey_credentials, pin_credentials, vault_meta; ALTER SEQUENCE vault_sync_seq RESTART WITH 1;`)
	if err != nil {
		t.Fatalf("truncate tables: %v", err)
	}
}

func sendProto(t *testing.T, app *fiber.App, method, path string, req proto.Message, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var body io.Reader
	if req != nil {
		b, err := proto.Marshal(req)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		body = bytes.NewReader(b)
	}
	httpReq := httptest.NewRequest(method, path, body)
	if req != nil {
		httpReq.Header.Set("Content-Type", httpadapter.ContentTypeProtobuf)
	}
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := app.Test(httpReq, fiber.TestConfig{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("app.Test %s %s: %v", method, path, err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, raw
}

func TestFullBackendProtobufAndPostgresIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := infra.NewPostgresPool(ctx, testDBURL())
	if err != nil {
		if os.Getenv("TEST_DATABASE_URL") == "" {
			t.Skipf("skipping postgres integration test (TEST_DATABASE_URL unset and default DB unavailable): %v", err)
		}
		t.Fatalf("connect test postgres: %v", err)
	}
	defer pool.Close()

	if err := infra.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	truncateAll(t, ctx, pool)
	defer truncateAll(t, ctx, pool)

	txManager := postgres.NewTxManager(pool)
	vaultRepo := postgres.NewVaultRepo(pool)
	passkeyRepo := postgres.NewPasskeyRepo(pool)
	pinRepo := postgres.NewPinRepo(pool)
	sessionRepo := postgres.NewSessionRepo(pool)

	const bootToken = "test-one-time-bootstrap-token"
	getMetaUC := usecase.NewGetMetaUsecase(vaultRepo, passkeyRepo, pinRepo)
	bootstrapUC := usecase.NewBootstrapVaultUsecase(txManager, bootToken, time.Hour)
	authUC := usecase.NewAuthenticateUsecase(vaultRepo, sessionRepo, time.Hour)
	enrollPasskeyUC := usecase.NewEnrollPasskeyUsecase(passkeyRepo)
	authPrfUC := usecase.NewAuthenticatePrfUsecase(passkeyRepo, sessionRepo, time.Hour)
	setPinUC := usecase.NewSetPinUsecase(pinRepo)
	authPinUC := usecase.NewAuthenticatePinUsecase(txManager, time.Hour)
	logoutUC := usecase.NewLogoutUsecase(sessionRepo)
	pullUC := usecase.NewPullDeltaUsecase(txManager)
	pushUC := usecase.NewPushMutationsUsecase(txManager)
	gcUC := usecase.NewTombstoneGCUsecase(txManager)

	app := httpadapter.NewApp(httpadapter.RouterDeps{
		CORSAllowedOrigins: "http://localhost:5173",
		AuthRateLimitMax:   100,
		SyncRateLimitMax:   200,
		Sessions:           sessionRepo,
		VaultHandler:       httpadapter.NewVaultHandler(getMetaUC, bootstrapUC),
		AuthHandler:        httpadapter.NewAuthHandler(authUC, enrollPasskeyUC, authPrfUC, setPinUC, authPinUC, logoutUC),
		SyncHandler:        httpadapter.NewSyncHandler(pullUC, pushUC),
	})

	// 1. Unbootstrapped meta + security headers check
	resp, raw := sendProto(t, app, http.MethodGet, "/api/v1/vault/meta", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("meta status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, httpadapter.ContentTypeProtobuf) {
		t.Fatalf("unexpected Content-Type: %s", ct)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("missing Cache-Control: no-store")
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("missing strict CSP")
	}
	var metaResp vaultv1.GetVaultMetaResponse
	if err := proto.Unmarshal(raw, &metaResp); err != nil {
		t.Fatalf("unmarshal meta: %v", err)
	}
	if metaResp.IsBootstrapped {
		t.Fatal("expected is_bootstrapped=false")
	}

	vaultID := "01950f3c-4e1a-7b88-9c10-2a44f1234567"
	salt := bytes.Repeat([]byte{0x11}, 16)
	wrappedRecovery := bytes.Repeat([]byte{0x22}, 60)
	authKey := bytes.Repeat([]byte{0x33}, 32)
	bootReq := &vaultv1.BootstrapVaultRequest{
		VaultId:           vaultID,
		KdfParams:         &vaultv1.KdfParams{Algorithm: "argon2id", MemoryKib: 65536, Iterations: 3, Parallelism: 1},
		RecoverySalt:      salt,
		WrappedMkRecovery: wrappedRecovery,
		AuthKey:           authKey,
	}

	// 2. Wrong bootstrap token -> 401
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/vault/bootstrap", bootReq, map[string]string{"X-Bootstrap-Token": "bad"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad token, got %d", resp.StatusCode)
	}

	// 3. Valid bootstrap -> 200 + session token
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/vault/bootstrap", bootReq, map[string]string{"X-Bootstrap-Token": bootToken})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on bootstrap, got %d", resp.StatusCode)
	}
	var bootResp vaultv1.BootstrapVaultResponse
	if err := proto.Unmarshal(raw, &bootResp); err != nil {
		t.Fatalf("unmarshal bootResp: %v", err)
	}
	if bootResp.SessionToken == "" {
		t.Fatal("expected initial session token")
	}
	authHeader := map[string]string{"Authorization": "Bearer " + bootResp.SessionToken}

	// 4. Repeat bootstrap -> 409 ALREADY_BOOTSTRAPPED
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/vault/bootstrap", bootReq, map[string]string{"X-Bootstrap-Token": bootToken})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on repeat bootstrap, got %d", resp.StatusCode)
	}
	var errResp vaultv1.ErrorResponse
	if err := proto.Unmarshal(raw, &errResp); err != nil || errResp.Code != vaultv1.ErrorCode_ERROR_CODE_ALREADY_BOOTSTRAPPED {
		t.Fatalf("expected ERROR_CODE_ALREADY_BOOTSTRAPPED, got %+v err=%v", errResp, err)
	}

	// 5. Post-bootstrap Recovery Auth
	resp, _ = sendProto(t, app, http.MethodPost, "/api/v1/auth/session", &vaultv1.CreateSessionRequest{AuthKey: bytes.Repeat([]byte{0x99}, 32)}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong auth_key, got %d", resp.StatusCode)
	}
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/auth/session", &vaultv1.CreateSessionRequest{AuthKey: authKey}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid auth_key, got %d", resp.StatusCode)
	}
	var sessResp vaultv1.CreateSessionResponse
	_ = proto.Unmarshal(raw, &sessResp)
	if !bytes.Equal(sessResp.WrappedMkRecovery, wrappedRecovery) {
		t.Fatal("expected wrapped_mk_recovery returned post-auth")
	}

	// 6. WebAuthn PRF Enroll + Session + public meta check (NO secret leakage)
	credID := bytes.Repeat([]byte{0xA1}, 24)
	prfSalt := bytes.Repeat([]byte{0xB2}, 32)
	wrappedPrf := bytes.Repeat([]byte{0xC3}, 60)
	prfAuthKey := bytes.Repeat([]byte{0xD4}, 32)
	resp, _ = sendProto(t, app, http.MethodPost, "/api/v1/auth/passkey/enroll", &vaultv1.EnrollPasskeyRequest{
		CredentialId: credID,
		PrfSalt:      prfSalt,
		WrappedMkPrf: wrappedPrf,
		PrfAuthKey:   prfAuthKey,
		Label:        "MacBook Touch ID",
	}, authHeader)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on passkey enroll, got %d", resp.StatusCode)
	}

	resp, raw = sendProto(t, app, http.MethodGet, "/api/v1/vault/meta", nil, nil)
	if bytes.Contains(raw, wrappedRecovery) || bytes.Contains(raw, wrappedPrf) {
		t.Fatal("CRITICAL: meta endpoint leaked wrapped MK ciphertext!")
	}
	var postMeta vaultv1.GetVaultMetaResponse
	_ = proto.Unmarshal(raw, &postMeta)
	if !postMeta.IsBootstrapped || len(postMeta.PasskeyHints) != 1 || !bytes.Equal(postMeta.PasskeyHints[0].CredentialId, credID) {
		t.Fatalf("unexpected post-enroll meta: %+v", postMeta)
	}

	resp, _ = sendProto(t, app, http.MethodPost, "/api/v1/auth/session/prf", &vaultv1.CreatePrfSessionRequest{
		CredentialId: credID,
		PrfAuthKey:   bytes.Repeat([]byte{0x00}, 32),
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong prf_auth_key, got %d", resp.StatusCode)
	}
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/auth/session/prf", &vaultv1.CreatePrfSessionRequest{
		CredentialId: credID,
		PrfAuthKey:   prfAuthKey,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid prf session, got %d", resp.StatusCode)
	}
	var prfSessResp vaultv1.CreatePrfSessionResponse
	_ = proto.Unmarshal(raw, &prfSessResp)
	if !bytes.Equal(prfSessResp.WrappedMkPrf, wrappedPrf) {
		t.Fatal("expected wrapped_mk_prf returned post-auth")
	}

	// 7. Sync Push: Group + App + History + Conflict Rules
	groupID1 := "01950f3c-4e1a-7b88-9c10-000000000001"
	groupID2 := "01950f3c-4e1a-7b88-9c10-000000000002"
	appID1 := "01950f3c-4e1a-7b88-9c10-000000000011"
	appID2 := "01950f3c-4e1a-7b88-9c10-000000000012"
	histID := "01950f3c-4e1a-7b88-9c10-000000000021"
	missingID := "01950f3c-4e1a-7b88-9c10-000000000099"
	idx1 := bytes.Repeat([]byte{0x01}, 32)
	idx2 := bytes.Repeat([]byte{0x02}, 32)
	nonce := bytes.Repeat([]byte{0x0A}, 12)
	cipher := bytes.Repeat([]byte{0x0B}, 32)

	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/sync/push", &vaultv1.PushMutationsRequest{
		AtomicBatch: true,
		Mutations: []*vaultv1.SyncMutation{
			{Id: groupID1, RecordType: vaultv1.RecordType_RECORD_TYPE_IDENTITY_GROUP, IdentityBlindIndex: idx1, Ciphertext: cipher, Nonce: nonce, AadVersion: 1, BaseVersion: 0},
			{Id: groupID2, RecordType: vaultv1.RecordType_RECORD_TYPE_IDENTITY_GROUP, IdentityBlindIndex: idx2, Ciphertext: cipher, Nonce: nonce, AadVersion: 1, BaseVersion: 0},
			{Id: appID1, RecordType: vaultv1.RecordType_RECORD_TYPE_APPLICATION, ParentId: groupID1, IdentityBlindIndex: idx1, Ciphertext: cipher, Nonce: nonce, AadVersion: 1, BaseVersion: 0},
			{Id: appID2, RecordType: vaultv1.RecordType_RECORD_TYPE_APPLICATION, ParentId: groupID2, IdentityBlindIndex: idx2, Ciphertext: cipher, Nonce: nonce, AadVersion: 1, BaseVersion: 0},
			{Id: histID, RecordType: vaultv1.RecordType_RECORD_TYPE_CHANGE_HISTORY, Ciphertext: cipher, Nonce: nonce, AadVersion: 1, BaseVersion: 0},
		},
	}, authHeader)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("push status = %d", resp.StatusCode)
	}
	var pushResp vaultv1.PushMutationsResponse
	_ = proto.Unmarshal(raw, &pushResp)
	if len(pushResp.Applied) != 5 || len(pushResp.Conflicts) != 0 {
		t.Fatalf("expected 5 applied, 0 conflicts, got %+v", pushResp)
	}

	// Verify NOT_FOUND (base_version > 0 on missing ID must NOT upsert)
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/sync/push", &vaultv1.PushMutationsRequest{
		Mutations: []*vaultv1.SyncMutation{
			{Id: missingID, RecordType: vaultv1.RecordType_RECORD_TYPE_IDENTITY_GROUP, IdentityBlindIndex: idx1, Ciphertext: cipher, Nonce: nonce, AadVersion: 1, BaseVersion: 2},
		},
	}, authHeader)
	var notFoundResp vaultv1.PushMutationsResponse
	_ = proto.Unmarshal(raw, &notFoundResp)
	if len(notFoundResp.Conflicts) != 1 || notFoundResp.Conflicts[0].Reason != vaultv1.ConflictReason_CONFLICT_REASON_NOT_FOUND {
		t.Fatalf("expected CONFLICT_REASON_NOT_FOUND, got %+v", notFoundResp)
	}

	// Verify atomic_batch rollback when 2nd item conflicts
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/sync/push", &vaultv1.PushMutationsRequest{
		AtomicBatch: true,
		Mutations: []*vaultv1.SyncMutation{
			{Id: groupID1, RecordType: vaultv1.RecordType_RECORD_TYPE_IDENTITY_GROUP, IdentityBlindIndex: idx1, Ciphertext: bytes.Repeat([]byte{0xEE}, 32), Nonce: nonce, AadVersion: 1, BaseVersion: 1},
			{Id: appID1, RecordType: vaultv1.RecordType_RECORD_TYPE_APPLICATION, ParentId: groupID1, IdentityBlindIndex: idx1, Ciphertext: cipher, Nonce: nonce, AadVersion: 1, BaseVersion: 99},
		},
	}, authHeader)
	var atomicResp vaultv1.PushMutationsResponse
	_ = proto.Unmarshal(raw, &atomicResp)
	if len(atomicResp.Applied) != 0 || len(atomicResp.Conflicts) != 1 || atomicResp.Conflicts[0].Reason != vaultv1.ConflictReason_CONFLICT_REASON_VERSION_MISMATCH {
		t.Fatalf("expected atomic rollback with VERSION_MISMATCH, got %+v", atomicResp)
	}
	var dbVer int64
	if err := pool.QueryRow(ctx, `SELECT version FROM vault_records WHERE id = $1`, groupID1).Scan(&dbVer); err != nil || dbVer != 1 {
		t.Fatalf("atomic rollback failed, groupID1 version=%d err=%v", dbVer, err)
	}

	// Verify PARENT_DELETED conflict when pointing to missing/deleted group
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/sync/push", &vaultv1.PushMutationsRequest{
		Mutations: []*vaultv1.SyncMutation{
			{Id: "01950f3c-4e1a-7b88-9c10-000000000055", RecordType: vaultv1.RecordType_RECORD_TYPE_APPLICATION, ParentId: missingID, IdentityBlindIndex: idx1, Ciphertext: cipher, Nonce: nonce, AadVersion: 1, BaseVersion: 0},
		},
	}, authHeader)
	var parentResp vaultv1.PushMutationsResponse
	_ = proto.Unmarshal(raw, &parentResp)
	if len(parentResp.Conflicts) != 1 || parentResp.Conflicts[0].Reason != vaultv1.ConflictReason_CONFLICT_REASON_PARENT_DELETED {
		t.Fatalf("expected CONFLICT_REASON_PARENT_DELETED, got %+v", parentResp)
	}

	// 8. Selective Pull with identity_blind_indexes returns matching app + BOTH IDENTITY_GROUP headers
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/sync/pull", &vaultv1.PullDeltaRequest{
		SinceSyncVersion:     0,
		IdentityBlindIndexes: [][]byte{idx1},
		IncludeChangeHistory: false,
		Limit:                50,
	}, authHeader)
	var selResp vaultv1.PullDeltaResponse
	_ = proto.Unmarshal(raw, &selResp)
	if len(selResp.Records) != 3 { // group1, group2, app1
		t.Fatalf("expected 3 selective records (2 group headers + 1 app), got %d", len(selResp.Records))
	}

	// 9. Pagination with limit=1
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/sync/pull", &vaultv1.PullDeltaRequest{
		SinceSyncVersion:     0,
		IncludeChangeHistory: true,
		Limit:                1,
	}, authHeader)
	var page1 vaultv1.PullDeltaResponse
	_ = proto.Unmarshal(raw, &page1)
	if !page1.HasMore || len(page1.Records) != 1 || page1.PageCursorSyncVersion != 1 {
		t.Fatalf("unexpected page1: hasMore=%v len=%d cursor=%d", page1.HasMore, len(page1.Records), page1.PageCursorSyncVersion)
	}

	// 10. Tombstone GC + SYNC_RESET_REQUIRED
	resp, _ = sendProto(t, app, http.MethodPost, "/api/v1/sync/push", &vaultv1.PushMutationsRequest{
		Mutations: []*vaultv1.SyncMutation{
			{Id: histID, RecordType: vaultv1.RecordType_RECORD_TYPE_CHANGE_HISTORY, Ciphertext: cipher, Nonce: nonce, AadVersion: 1, BaseVersion: 1, IsDeleted: true},
		},
	}, authHeader)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tombstone push failed: %d", resp.StatusCode)
	}
	if _, err := pool.Exec(ctx, `UPDATE vault_records SET deleted_at = NOW() - INTERVAL '100 days' WHERE id = $1`, histID); err != nil {
		t.Fatalf("age tombstone: %v", err)
	}
	deletedCount, newFloor, err := gcUC.PruneExpiredTombstones(ctx, 90*24*time.Hour)
	if err != nil || deletedCount != 1 || newFloor <= 0 {
		t.Fatalf("unexpected gc result: count=%d floor=%d err=%v", deletedCount, newFloor, err)
	}
	resp, raw = sendProto(t, app, http.MethodPost, "/api/v1/sync/pull", &vaultv1.PullDeltaRequest{
		SinceSyncVersion: 1,
	}, authHeader)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 SYNC_RESET_REQUIRED, got %d", resp.StatusCode)
	}
	var resetErr vaultv1.ErrorResponse
	_ = proto.Unmarshal(raw, &resetErr)
	if resetErr.Code != vaultv1.ErrorCode_ERROR_CODE_SYNC_RESET_REQUIRED {
		t.Fatalf("expected ERROR_CODE_SYNC_RESET_REQUIRED, got %v", resetErr.Code)
	}

	// 11. Explicit logout revokes session token
	resp, _ = sendProto(t, app, http.MethodPost, "/api/v1/auth/logout", &vaultv1.LogoutRequest{}, authHeader)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout failed: %d", resp.StatusCode)
	}
	resp, _ = sendProto(t, app, http.MethodPost, "/api/v1/sync/pull", &vaultv1.PullDeltaRequest{SinceSyncVersion: 0}, authHeader)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout revocation, got %d", resp.StatusCode)
	}
}
