package usecase

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"vault/internal/domain"
)

type memStore struct {
	meta     *domain.VaultMeta
	passkeys map[string]domain.PasskeyCredential
	pin      *domain.PinCredential
	sessions map[string]domain.AuthSession
	records  map[string]domain.VaultRecord
	syncSeq  int64

	pullRows     []domain.VaultRecord
	pruneCount   int64
	pruneMaxSync int64

	getMetaErr            error
	createMetaErr         error
	updateLatestSyncErr   error
	advanceFloorErr       error
	listHintsErr          error
	getPasskeyErr         error
	savePasskeyErr        error
	createSessionErr      error
	getPinErr             error
	upsertPinErr          error
	updatePinFailsErr     error
	deletePinErr          error
	revokeAllErr          error
	acquireLockErr        error
	nextSyncErr           error
	getRecordErr          error
	insertRecordErr       error
	updateRecordErr       error
	pullRecordsErr        error
	pruneErr              error
	failUpdatePinOnSecond bool
	updatePinCalls        int
}

func newMemStore() *memStore {
	return &memStore{
		passkeys: make(map[string]domain.PasskeyCredential),
		sessions: make(map[string]domain.AuthSession),
		records:  make(map[string]domain.VaultRecord),
	}
}

func (s *memStore) GetMeta(context.Context) (*domain.VaultMeta, error) {
	if s.getMetaErr != nil {
		return nil, s.getMetaErr
	}
	if s.meta == nil {
		return nil, domain.ErrNotBootstrapped
	}
	cp := *s.meta
	return &cp, nil
}

func (s *memStore) CreateMeta(_ context.Context, meta domain.VaultMeta) error {
	if s.createMetaErr != nil {
		return s.createMetaErr
	}
	if s.meta != nil {
		return domain.ErrAlreadyBootstrapped
	}
	cp := meta
	s.meta = &cp
	return nil
}

func (s *memStore) UpdateLatestSyncVersion(_ context.Context, sv int64) error {
	if s.updateLatestSyncErr != nil {
		return s.updateLatestSyncErr
	}
	if s.meta != nil && sv > s.meta.LatestSyncVersion {
		s.meta.LatestSyncVersion = sv
	}
	return nil
}

func (s *memStore) AdvanceTombstoneFloor(_ context.Context, floor int64) error {
	if s.advanceFloorErr != nil {
		return s.advanceFloorErr
	}
	if s.meta != nil && floor > s.meta.TombstoneFloor {
		s.meta.TombstoneFloor = floor
	}
	return nil
}

func (s *memStore) ListHints(context.Context) ([]domain.PasskeyHint, error) {
	if s.listHintsErr != nil {
		return nil, s.listHintsErr
	}
	var out []domain.PasskeyHint
	for _, p := range s.passkeys {
		out = append(out, domain.PasskeyHint{CredentialID: p.CredentialID, PrfSalt: p.PrfSalt})
	}
	return out, nil
}

func (s *memStore) GetByCredentialID(_ context.Context, id []byte) (*domain.PasskeyCredential, error) {
	if s.getPasskeyErr != nil {
		return nil, s.getPasskeyErr
	}
	c, ok := s.passkeys[string(id)]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := c
	return &cp, nil
}

func (s *memStore) Save(_ context.Context, c domain.PasskeyCredential) error {
	if s.savePasskeyErr != nil {
		return s.savePasskeyErr
	}
	s.passkeys[string(c.CredentialID)] = c
	return nil
}

func (s *memStore) Create(_ context.Context, sess domain.AuthSession) error {
	if s.createSessionErr != nil {
		return s.createSessionErr
	}
	s.sessions[string(sess.TokenHash)] = sess
	return nil
}

func (s *memStore) GetActive(_ context.Context, hash []byte, now time.Time) (*domain.AuthSession, error) {
	sess, ok := s.sessions[string(hash)]
	if !ok || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
		return nil, domain.ErrUnauthorized
	}
	cp := sess
	return &cp, nil
}

func (s *memStore) Revoke(_ context.Context, hash []byte, revokedAt time.Time) (bool, error) {
	sess, ok := s.sessions[string(hash)]
	if !ok {
		return false, nil
	}
	sess.RevokedAt = &revokedAt
	s.sessions[string(hash)] = sess
	return true, nil
}

func (s *memStore) RevokeAll(_ context.Context, revokedAt time.Time) error {
	if s.revokeAllErr != nil {
		return s.revokeAllErr
	}
	for k, sess := range s.sessions {
		if sess.RevokedAt == nil {
			t := revokedAt
			sess.RevokedAt = &t
			s.sessions[k] = sess
		}
	}
	return nil
}

func (s *memStore) Get(context.Context) (*domain.PinCredential, error) {
	if s.getPinErr != nil {
		return nil, s.getPinErr
	}
	if s.pin == nil {
		return nil, domain.ErrNotFound
	}
	cp := *s.pin
	return &cp, nil
}

func (s *memStore) GetForUpdate(ctx context.Context) (*domain.PinCredential, error) {
	return s.Get(ctx)
}

func (s *memStore) Upsert(_ context.Context, cred domain.PinCredential) error {
	if s.upsertPinErr != nil {
		return s.upsertPinErr
	}
	cp := cred
	s.pin = &cp
	return nil
}

func (s *memStore) UpdateFailedAttempts(_ context.Context, attempts int32, updatedAt time.Time) error {
	s.updatePinCalls++
	if s.updatePinFailsErr != nil {
		return s.updatePinFailsErr
	}
	if s.failUpdatePinOnSecond && s.updatePinCalls >= 2 {
		return errors.New("pin update failed")
	}
	if s.pin == nil {
		return domain.ErrNotFound
	}
	s.pin.FailedAttempts = attempts
	s.pin.UpdatedAt = updatedAt
	return nil
}

func (s *memStore) Delete(context.Context) error {
	if s.deletePinErr != nil {
		return s.deletePinErr
	}
	s.pin = nil
	return nil
}

func (s *memStore) AcquireSyncWriteLock(context.Context) error {
	return s.acquireLockErr
}

func (s *memStore) NextSyncVersion(context.Context) (int64, error) {
	if s.nextSyncErr != nil {
		return 0, s.nextSyncErr
	}
	s.syncSeq++
	return s.syncSeq, nil
}

func (s *memStore) GetRecordByID(_ context.Context, id string) (*domain.VaultRecord, error) {
	if s.getRecordErr != nil {
		return nil, s.getRecordErr
	}
	r, ok := s.records[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := r
	return &cp, nil
}

func (s *memStore) InsertRecord(_ context.Context, r domain.VaultRecord) error {
	if s.insertRecordErr != nil {
		return s.insertRecordErr
	}
	s.records[r.ID] = r
	return nil
}

func (s *memStore) UpdateRecord(_ context.Context, r domain.VaultRecord) error {
	if s.updateRecordErr != nil {
		return s.updateRecordErr
	}
	s.records[r.ID] = r
	return nil
}

func (s *memStore) PullRecords(context.Context, domain.PullParams, int) ([]domain.VaultRecord, error) {
	if s.pullRecordsErr != nil {
		return nil, s.pullRecordsErr
	}
	return s.pullRows, nil
}

func (s *memStore) PruneExpiredTombstones(context.Context, time.Time) (int64, int64, error) {
	if s.pruneErr != nil {
		return 0, 0, s.pruneErr
	}
	return s.pruneCount, s.pruneMaxSync, nil
}

type memTx struct {
	s      *memStore
	txErr  error
	readErr error
}

func (t *memTx) repos() domain.TxRepos {
	return domain.TxRepos{Vault: t.s, Passkeys: t.s, Pin: t.s, Sessions: t.s, Sync: t.s}
}

func (t *memTx) WithinTx(ctx context.Context, fn func(context.Context, domain.TxRepos) error) error {
	if t.txErr != nil {
		return t.txErr
	}
	return fn(ctx, t.repos())
}

func (t *memTx) WithinReadOnlyRepeatableReadTx(ctx context.Context, fn func(context.Context, domain.TxRepos) error) error {
	if t.readErr != nil {
		return t.readErr
	}
	return fn(ctx, t.repos())
}

const (
	testVaultID = "01950f3c-4e1a-7b88-9c10-2a44f1234567"
	testGroupID = "01950f3c-4e1a-7b88-9c10-2a44f1234568"
	testAppID   = "01950f3c-4e1a-7b88-9c10-2a44f1234569"
)

func seedBootstrapped(s *memStore, authKey []byte) {
	s.meta = &domain.VaultMeta{
		ID:                testVaultID,
		KdfAlgo:           "argon2id",
		KdfParams:         domain.KdfParams{Algorithm: "argon2id", MemoryKiB: 65536, Iterations: 3, Parallelism: 1},
		RecoverySalt:      bytes.Repeat([]byte{0x11}, 16),
		WrappedMkRecovery: bytes.Repeat([]byte{0x22}, 60),
		AuthVerifierHash:  sha256Bytes(authKey),
		SchemaVersion:     1,
		LatestSyncVersion: 5,
		TombstoneFloor:    2,
		UpdatedAt:         time.Now().UTC(),
	}
}

func TestBootstrapAndConstantTimeAuth(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	tx := &memTx{s: store}
	authKey := bytes.Repeat([]byte{0x42}, 32)
	wrongKey := bytes.Repeat([]byte{0x99}, 32)
	salt := bytes.Repeat([]byte{0x11}, 16)
	wrapped := bytes.Repeat([]byte{0x22}, 60)

	// Empty server bootstrap token
	emptyUC := NewBootstrapVaultUsecase(tx, "", 0)
	if _, err := emptyUC.Execute(ctx, BootstrapInput{}); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for empty server token, got %v", err)
	}

	bootUC := NewBootstrapVaultUsecase(tx, "secret-token", 0)
	cases := []struct {
		name string
		in   BootstrapInput
		want error
	}{
		{"wrong token", BootstrapInput{BootstrapToken: "wrong-token"}, domain.ErrUnauthorized},
		{"bad uuid", BootstrapInput{BootstrapToken: "secret-token", VaultID: "not-a-uuid"}, domain.ErrInvalidArgument},
		{"bad salt", BootstrapInput{BootstrapToken: "secret-token", VaultID: testVaultID, RecoverySalt: []byte{1}}, domain.ErrInvalidArgument},
		{"short wrapped", BootstrapInput{BootstrapToken: "secret-token", VaultID: testVaultID, RecoverySalt: salt, WrappedMkRecovery: []byte{1}}, domain.ErrInvalidArgument},
		{"bad authKey", BootstrapInput{BootstrapToken: "secret-token", VaultID: testVaultID, RecoverySalt: salt, WrappedMkRecovery: wrapped, AuthKey: []byte{1}}, domain.ErrInvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := bootUC.Execute(ctx, tc.in); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, err)
			}
		})
	}

	// DB error on GetMeta
	store.getMetaErr = errors.New("db down")
	if _, err := bootUC.Execute(ctx, BootstrapInput{
		BootstrapToken: "secret-token", VaultID: testVaultID, RecoverySalt: salt, WrappedMkRecovery: wrapped, AuthKey: authKey,
	}); err == nil {
		t.Fatal("expected db error")
	}
	store.getMetaErr = nil

	// DB error on CreateMeta
	store.createMetaErr = errors.New("insert failed")
	if _, err := bootUC.Execute(ctx, BootstrapInput{
		BootstrapToken: "secret-token", VaultID: testVaultID, RecoverySalt: salt, WrappedMkRecovery: wrapped, AuthKey: authKey,
	}); err == nil {
		t.Fatal("expected createMeta error")
	}
	store.createMetaErr = nil

	// Happy path (empty algorithm defaults to argon2id)
	res, err := bootUC.Execute(ctx, BootstrapInput{
		BootstrapToken:    "secret-token",
		VaultID:           testVaultID,
		KdfParams:         domain.KdfParams{MemoryKiB: 65536, Iterations: 3, Parallelism: 1},
		RecoverySalt:      salt,
		WrappedMkRecovery: wrapped,
		AuthKey:           authKey,
	})
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	if res.SessionToken == "" || store.meta.KdfAlgo != "argon2id" {
		t.Fatalf("unexpected bootstrap result: %+v meta=%+v", res, store.meta)
	}

	// Second bootstrap must fail permanently
	if _, err := bootUC.Execute(ctx, BootstrapInput{
		BootstrapToken: "secret-token", VaultID: testVaultID, RecoverySalt: salt, WrappedMkRecovery: wrapped, AuthKey: authKey,
	}); !errors.Is(err, domain.ErrAlreadyBootstrapped) {
		t.Fatalf("expected ErrAlreadyBootstrapped, got %v", err)
	}

	// AuthenticateUsecase branches
	authUC := NewAuthenticateUsecase(store, store, 0)
	if _, err := authUC.Execute(ctx, []byte{1}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument, got %v", err)
	}
	store.getMetaErr = errors.New("meta err")
	if _, err := authUC.Execute(ctx, authKey); err == nil {
		t.Fatal("expected meta error")
	}
	store.getMetaErr = nil

	if _, err := authUC.Execute(ctx, wrongKey); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong auth key, got %v", err)
	}
	store.createSessionErr = errors.New("session err")
	if _, err := authUC.Execute(ctx, authKey); err == nil {
		t.Fatal("expected session create error")
	}
	store.createSessionErr = nil

	authRes, err := authUC.Execute(ctx, authKey)
	if err != nil {
		t.Fatalf("auth failed: %v", err)
	}
	if !bytes.Equal(authRes.WrappedMkRecovery, wrapped) {
		t.Fatal("expected wrapped MK returned post-auth")
	}
}

func TestPinSetAuthAndFiveAttemptWipe(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	tx := &memTx{s: store}
	pinSalt := bytes.Repeat([]byte{0x12}, 16)
	wrappedPin := bytes.Repeat([]byte{0x34}, 60)
	pinAuthKey := bytes.Repeat([]byte{0x56}, 32)
	wrongPinAuthKey := bytes.Repeat([]byte{0x78}, 32)

	// SetPin validation branches
	setUC := NewSetPinUsecase(store)
	if err := setUC.Execute(ctx, SetPinInput{PinSalt: []byte{1}, WrappedMkPin: wrappedPin, PinAuthKey: pinAuthKey}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for short pin salt, got %v", err)
	}
	if err := setUC.Execute(ctx, SetPinInput{PinSalt: pinSalt, WrappedMkPin: []byte{1}, PinAuthKey: pinAuthKey}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for short wrapped pin, got %v", err)
	}
	if err := setUC.Execute(ctx, SetPinInput{PinSalt: pinSalt, WrappedMkPin: wrappedPin, PinAuthKey: []byte{1}}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for bad pin auth key, got %v", err)
	}

	authPinUC := NewAuthenticatePinUsecase(tx, 0)
	if _, err := authPinUC.Execute(ctx, []byte{1}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument, got %v", err)
	}
	// Missing PIN -> ErrPinWiped
	if _, err := authPinUC.Execute(ctx, pinAuthKey); !errors.Is(err, domain.ErrPinWiped) {
		t.Fatalf("expected ErrPinWiped when no pin exists, got %v", err)
	}
	// DB error on GetForUpdate
	store.getPinErr = errors.New("pin db err")
	if _, err := authPinUC.Execute(ctx, pinAuthKey); err == nil {
		t.Fatal("expected pin db error")
	}
	store.getPinErr = nil

	// Active session to verify RevokeAll on wipe
	activeHash := sha256Bytes([]byte("active-token"))
	_ = store.Create(ctx, domain.AuthSession{
		TokenHash: activeHash,
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	})

	if err := setUC.Execute(ctx, SetPinInput{PinSalt: pinSalt, WrappedMkPin: wrappedPin, PinAuthKey: pinAuthKey}); err != nil {
		t.Fatalf("set pin failed: %v", err)
	}

	// Wrong attempt 1 -> increments to 1
	if _, err := authPinUC.Execute(ctx, wrongPinAuthKey); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
	// Correct PIN resets FailedAttempts back to 0
	store.createSessionErr = errors.New("session create err")
	if _, err := authPinUC.Execute(ctx, pinAuthKey); err == nil {
		t.Fatal("expected session create error")
	}
	store.createSessionErr = nil
	res, err := authPinUC.Execute(ctx, pinAuthKey)
	if err != nil {
		t.Fatalf("expected PIN auth success, got %v", err)
	}
	if res.SessionToken == "" || !bytes.Equal(res.WrappedMkPin, wrappedPin) {
		t.Fatalf("unexpected PIN auth result: %+v", res)
	}

	// Fail on resetting FailedAttempts
	store.pin.FailedAttempts = 1
	store.updatePinFailsErr = errors.New("reset err")
	if _, err := authPinUC.Execute(ctx, pinAuthKey); err == nil {
		t.Fatal("expected reset failed_attempts error")
	}
	// Fail on incrementing FailedAttempts
	if _, err := authPinUC.Execute(ctx, wrongPinAuthKey); err == nil {
		t.Fatal("expected increment failed_attempts error")
	}
	store.updatePinFailsErr = nil
	store.pin.FailedAttempts = 0

	// Attempts 1..4 wrong -> ErrUnauthorized
	for i := 1; i <= 4; i++ {
		if _, err := authPinUC.Execute(ctx, wrongPinAuthKey); !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("attempt %d: expected ErrUnauthorized, got %v", i, err)
		}
	}

	// Error paths on 5th attempt (Delete / RevokeAll)
	store.deletePinErr = errors.New("delete pin err")
	if _, err := authPinUC.Execute(ctx, wrongPinAuthKey); err == nil {
		t.Fatal("expected delete pin error")
	}
	store.deletePinErr = nil

	store.revokeAllErr = errors.New("revoke all err")
	if _, err := authPinUC.Execute(ctx, wrongPinAuthKey); err == nil {
		t.Fatal("expected revoke all error")
	}
	store.revokeAllErr = nil

	// Re-seed PIN at 4 failed attempts (since Delete above succeeded in memStore before RevokeAll errored).
	store.pin = &domain.PinCredential{
		PinSalt:             pinSalt,
		WrappedMkPin:        wrappedPin,
		PinAuthVerifierHash: sha256Bytes(pinAuthKey),
		FailedAttempts:      4,
		MaxAttempts:         DefaultPinMaxAttempts,
	}

	// Attempt 5 wrong -> WIPES pin_credentials AND revokes sessions -> ErrPinWiped
	if _, err := authPinUC.Execute(ctx, wrongPinAuthKey); !errors.Is(err, domain.ErrPinWiped) {
		t.Fatalf("attempt 5: expected ErrPinWiped, got %v", err)
	}
	if store.pin != nil {
		t.Fatal("expected pin_credentials deleted on 5th failed attempt")
	}
	if _, err := store.GetActive(ctx, activeHash, time.Now()); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected existing sessions revoked on PIN wipe, got %v", err)
	}
}

func TestPasskeyEnrollAndPrfAuth(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	credID := []byte("cred-id-1")
	prfSalt := bytes.Repeat([]byte{0x21}, 32)
	wrappedPrf := bytes.Repeat([]byte{0x32}, 60)
	prfAuthKey := bytes.Repeat([]byte{0x43}, 32)
	wrongPrfKey := bytes.Repeat([]byte{0x54}, 32)

	enrollUC := NewEnrollPasskeyUsecase(store)
	badInputs := []EnrollPasskeyInput{
		{CredentialID: nil, PrfSalt: prfSalt, WrappedMkPrf: wrappedPrf, PrfAuthKey: prfAuthKey},
		{CredentialID: bytes.Repeat([]byte{1}, 1025), PrfSalt: prfSalt, WrappedMkPrf: wrappedPrf, PrfAuthKey: prfAuthKey},
		{CredentialID: credID, PrfSalt: []byte{1}, WrappedMkPrf: wrappedPrf, PrfAuthKey: prfAuthKey},
		{CredentialID: credID, PrfSalt: prfSalt, WrappedMkPrf: []byte{1}, PrfAuthKey: prfAuthKey},
		{CredentialID: credID, PrfSalt: prfSalt, WrappedMkPrf: wrappedPrf, PrfAuthKey: []byte{1}},
	}
	for i, in := range badInputs {
		if err := enrollUC.Execute(ctx, in); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("case %d: expected ErrInvalidArgument, got %v", i, err)
		}
	}

	// Happy path with >128 char label truncation
	if err := enrollUC.Execute(ctx, EnrollPasskeyInput{
		CredentialID: credID,
		PrfSalt:      prfSalt,
		WrappedMkPrf: wrappedPrf,
		PrfAuthKey:   prfAuthKey,
		Label:        strings.Repeat("a", 200),
	}); err != nil {
		t.Fatalf("enroll failed: %v", err)
	}
	if len(store.passkeys[string(credID)].Label) != 128 {
		t.Fatalf("expected truncated label length 128, got %d", len(store.passkeys[string(credID)].Label))
	}

	prfUC := NewAuthenticatePrfUsecase(store, store, 0)
	if _, err := prfUC.Execute(ctx, nil, prfAuthKey); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument, got %v", err)
	}
	if _, err := prfUC.Execute(ctx, []byte("missing"), prfAuthKey); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for missing cred, got %v", err)
	}
	store.getPasskeyErr = errors.New("passkey db err")
	if _, err := prfUC.Execute(ctx, credID, prfAuthKey); err == nil {
		t.Fatal("expected passkey db error")
	}
	store.getPasskeyErr = nil

	if _, err := prfUC.Execute(ctx, credID, wrongPrfKey); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong key, got %v", err)
	}
	store.createSessionErr = errors.New("sess err")
	if _, err := prfUC.Execute(ctx, credID, prfAuthKey); err == nil {
		t.Fatal("expected session create error")
	}
	store.createSessionErr = nil

	res, err := prfUC.Execute(ctx, credID, prfAuthKey)
	if err != nil {
		t.Fatalf("prf auth failed: %v", err)
	}
	if res.SessionToken == "" || !bytes.Equal(res.WrappedMkPrf, wrappedPrf) {
		t.Fatalf("unexpected prf auth result: %+v", res)
	}
}

func TestGetMetaAndLogout(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	metaUC := NewGetMetaUsecase(store, store, store)

	// Not bootstrapped
	proj, err := metaUC.Execute(ctx)
	if err != nil || proj.IsBootstrapped {
		t.Fatalf("expected unbootstrapped projection, got %+v err=%v", proj, err)
	}

	// GetMeta error
	store.getMetaErr = errors.New("meta db err")
	if _, err := metaUC.Execute(ctx); err == nil {
		t.Fatal("expected meta db error")
	}
	store.getMetaErr = nil

	seedBootstrapped(store, bytes.Repeat([]byte{0x42}, 32))
	store.passkeys["c1"] = domain.PasskeyCredential{CredentialID: []byte("c1"), PrfSalt: bytes.Repeat([]byte{1}, 32)}

	// ListHints error
	store.listHintsErr = errors.New("hints err")
	if _, err := metaUC.Execute(ctx); err == nil {
		t.Fatal("expected hints error")
	}
	store.listHintsErr = nil

	// Bootstrapped without PIN
	proj, err = metaUC.Execute(ctx)
	if err != nil || !proj.IsBootstrapped || proj.HasPin || len(proj.PasskeyHints) != 1 {
		t.Fatalf("unexpected projection without pin: %+v err=%v", proj, err)
	}

	// Bootstrapped with PIN (and clamped remaining when FailedAttempts > MaxAttempts)
	store.pin = &domain.PinCredential{
		PinSalt:        bytes.Repeat([]byte{2}, 16),
		MaxAttempts:    5,
		FailedAttempts: 7,
	}
	proj, err = metaUC.Execute(ctx)
	if err != nil || !proj.HasPin || proj.PinRemainingAttempts != 0 {
		t.Fatalf("expected clamped remaining 0, got %+v err=%v", proj, err)
	}

	// pin.Get error
	store.getPinErr = errors.New("pin err")
	if _, err := metaUC.Execute(ctx); err == nil {
		t.Fatal("expected pin get error")
	}
	store.getPinErr = nil

	// Logout branches
	logoutUC := NewLogoutUsecase(store)
	if _, err := logoutUC.Execute(ctx, ""); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for empty token, got %v", err)
	}
	raw := "my-session-token"
	hash := HashSessionToken(raw)
	_ = store.Create(ctx, domain.AuthSession{TokenHash: hash, ExpiresAt: time.Now().Add(time.Hour)})
	revoked, err := logoutUC.Execute(ctx, raw)
	if err != nil || !revoked {
		t.Fatalf("expected revoked=true, got %v err=%v", revoked, err)
	}
}

func TestPullDeltaAndTombstoneGC(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	tx := &memTx{s: store}
	seedBootstrapped(store, bytes.Repeat([]byte{0x42}, 32))

	pullUC := NewPullDeltaUsecase(tx)
	if _, err := pullUC.Execute(ctx, domain.PullParams{SinceSyncVersion: -1}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for negative cursor, got %v", err)
	}
	if _, err := pullUC.Execute(ctx, domain.PullParams{IdentityBlindIndexes: [][]byte{{1, 2}}}); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for bad blind index, got %v", err)
	}

	// Sync reset required when cursor < TombstoneFloor
	if _, err := pullUC.Execute(ctx, domain.PullParams{SinceSyncVersion: 1}); !errors.Is(err, domain.ErrSyncResetRequired) {
		t.Fatalf("expected ErrSyncResetRequired, got %v", err)
	}

	// PullRecords error & GetMeta error
	store.getMetaErr = errors.New("meta err")
	if _, err := pullUC.Execute(ctx, domain.PullParams{SinceSyncVersion: 0}); err == nil {
		t.Fatal("expected meta error")
	}
	store.getMetaErr = nil

	store.pullRecordsErr = errors.New("pull err")
	if _, err := pullUC.Execute(ctx, domain.PullParams{SinceSyncVersion: 0, Limit: 999}); err == nil {
		t.Fatal("expected pull error")
	}
	store.pullRecordsErr = nil

	// Pagination hasMore=true
	store.pullRows = []domain.VaultRecord{
		{ID: testGroupID, SyncVersion: 3},
		{ID: testAppID, SyncVersion: 5},
	}
	res, err := pullUC.Execute(ctx, domain.PullParams{SinceSyncVersion: 2, Limit: 1})
	if err != nil || !res.HasMore || len(res.Records) != 1 || res.PageCursorSyncVersion != 3 {
		t.Fatalf("unexpected paginated pull result: %+v err=%v", res, err)
	}

	// TombstoneGC
	gcUC := NewTombstoneGCUsecase(tx)
	store.acquireLockErr = errors.New("lock err")
	if _, _, err := gcUC.PruneExpiredTombstones(ctx, time.Hour); err == nil {
		t.Fatal("expected lock error")
	}
	store.acquireLockErr = nil

	store.getMetaErr = errors.New("meta err")
	if _, _, err := gcUC.PruneExpiredTombstones(ctx, time.Hour); err == nil {
		t.Fatal("expected meta error")
	}
	store.getMetaErr = nil

	store.pruneErr = errors.New("prune err")
	if _, _, err := gcUC.PruneExpiredTombstones(ctx, time.Hour); err == nil {
		t.Fatal("expected prune error")
	}
	store.pruneErr = nil

	store.pruneCount = 2
	store.pruneMaxSync = 1 // <= current floor 2, should not advance
	count, floor, err := gcUC.PruneExpiredTombstones(ctx, time.Hour)
	if err != nil || count != 2 || floor != 2 {
		t.Fatalf("unexpected gc result: count=%d floor=%d err=%v", count, floor, err)
	}

	store.pruneMaxSync = 9 // > current floor 2, should advance
	store.advanceFloorErr = errors.New("floor err")
	if _, _, err := gcUC.PruneExpiredTombstones(ctx, time.Hour); err == nil {
		t.Fatal("expected advance floor error")
	}
	store.advanceFloorErr = nil

	count, floor, err = gcUC.PruneExpiredTombstones(ctx, time.Hour)
	if err != nil || count != 2 || floor != 9 || store.meta.TombstoneFloor != 9 {
		t.Fatalf("expected floor advanced to 9, got count=%d floor=%d err=%v", count, floor, err)
	}
}

func TestPushMutationsAllBranches(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	tx := &memTx{s: store}
	seedBootstrapped(store, bytes.Repeat([]byte{0x42}, 32))
	pushUC := NewPushMutationsUsecase(tx)

	nonce := bytes.Repeat([]byte{1}, 12)
	ct := bytes.Repeat([]byte{2}, 20)
	blind := bytes.Repeat([]byte{3}, 32)

	// Validation error branches
	invalidMuts := []domain.SyncMutation{
		{ID: "bad-uuid", RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct},
		{ID: testGroupID, RecordType: domain.RecordType(99), Nonce: nonce, Ciphertext: ct},
		{ID: testAppID, RecordType: domain.RecordTypeApplication, ParentID: "bad-parent", Nonce: nonce, Ciphertext: ct},
		{ID: testGroupID, RecordType: domain.RecordTypeIdentityGroup, IdentityBlindIndex: []byte{1}, Nonce: nonce, Ciphertext: ct},
		{ID: testGroupID, RecordType: domain.RecordTypeIdentityGroup, Nonce: []byte{1}, Ciphertext: ct},
		{ID: testGroupID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: []byte{1}},
		{ID: testGroupID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct, BaseVersion: -1},
	}
	for i, m := range invalidMuts {
		if _, err := pushUC.Execute(ctx, domain.PushParams{Mutations: []domain.SyncMutation{m}}); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Fatalf("validation case %d: expected ErrInvalidArgument, got %v", i, err)
		}
	}

	// Empty batch
	emptyRes, err := pushUC.Execute(ctx, domain.PushParams{Mutations: nil})
	if err != nil || emptyRes.LatestSyncVersion != 5 {
		t.Fatalf("unexpected empty push result: %+v err=%v", emptyRes, err)
	}

	// Repo error branches
	store.acquireLockErr = errors.New("lock err")
	if _, err := pushUC.Execute(ctx, domain.PushParams{}); err == nil {
		t.Fatal("expected lock error")
	}
	store.acquireLockErr = nil

	store.getMetaErr = errors.New("meta err")
	if _, err := pushUC.Execute(ctx, domain.PushParams{}); err == nil {
		t.Fatal("expected meta error")
	}
	store.getMetaErr = nil

	// Create group + app in same batch (tests batchGroupActive + default AADVersion=1 + blind index)
	res, err := pushUC.Execute(ctx, domain.PushParams{
		AtomicBatch: true,
		Mutations: []domain.SyncMutation{
			{ID: testGroupID, RecordType: domain.RecordTypeIdentityGroup, IdentityBlindIndex: blind, Nonce: nonce, Ciphertext: ct, BaseVersion: 0},
			{ID: testAppID, RecordType: domain.RecordTypeApplication, ParentID: testGroupID, Nonce: nonce, Ciphertext: ct, BaseVersion: 0},
		},
	})
	if err != nil || len(res.Applied) != 2 || len(res.Conflicts) != 0 {
		t.Fatalf("expected 2 applied, got %+v err=%v", res, err)
	}

	// Update existing record + soft delete
	updRes, err := pushUC.Execute(ctx, domain.PushParams{
		Mutations: []domain.SyncMutation{
			{ID: testAppID, RecordType: domain.RecordTypeApplication, ParentID: testGroupID, Nonce: nonce, Ciphertext: ct, BaseVersion: 1, IsDeleted: true},
		},
	})
	if err != nil || len(updRes.Applied) != 1 || store.records[testAppID].DeletedAt == nil {
		t.Fatalf("expected soft delete applied, got %+v err=%v", updRes, err)
	}

	// All 4 conflict scenarios (non-atomic returns all conflicts)
	missingID := "01950f3c-4e1a-7b88-9c10-2a44f1234570"
	orphanAppID := "01950f3c-4e1a-7b88-9c10-2a44f1234571"
	missingParentID := "01950f3c-4e1a-7b88-9c10-2a44f1234572"
	cfRes, err := pushUC.Execute(ctx, domain.PushParams{
		AtomicBatch: false,
		Mutations: []domain.SyncMutation{
			// BaseVersion == 0 when exists
			{ID: testGroupID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct, BaseVersion: 0},
			// BaseVersion > 0 when missing (NotFound)
			{ID: missingID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct, BaseVersion: 1},
			// Version mismatch
			{ID: testGroupID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct, BaseVersion: 99},
			// Parent deleted/missing
			{ID: orphanAppID, RecordType: domain.RecordTypeApplication, ParentID: missingParentID, Nonce: nonce, Ciphertext: ct, BaseVersion: 0},
		},
	})
	if err != nil || len(cfRes.Conflicts) != 4 {
		t.Fatalf("expected 4 conflicts, got %+v err=%v", cfRes, err)
	}

	// Atomic batch with 1 valid + 1 conflict rolls back Applied
	atomicRes, err := pushUC.Execute(ctx, domain.PushParams{
		AtomicBatch: true,
		Mutations: []domain.SyncMutation{
			{ID: missingID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct, BaseVersion: 0},
			{ID: testGroupID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct, BaseVersion: 0},
		},
	})
	if err != nil || len(atomicRes.Applied) != 0 || len(atomicRes.Conflicts) != 1 {
		t.Fatalf("expected atomic rollback with 1 conflict, got %+v err=%v", atomicRes, err)
	}

	// Repo errors inside loop
	freshID := "01950f3c-4e1a-7b88-9c10-2a44f1234573"
	store.getRecordErr = errors.New("get rec err")
	if _, err := pushUC.Execute(ctx, domain.PushParams{Mutations: []domain.SyncMutation{{ID: freshID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct}}}); err == nil {
		t.Fatal("expected getRecord error")
	}
	store.getRecordErr = nil

	store.nextSyncErr = errors.New("seq err")
	if _, err := pushUC.Execute(ctx, domain.PushParams{Mutations: []domain.SyncMutation{{ID: freshID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct}}}); err == nil {
		t.Fatal("expected nextSync error")
	}
	store.nextSyncErr = nil

	store.insertRecordErr = errors.New("insert rec err")
	if _, err := pushUC.Execute(ctx, domain.PushParams{Mutations: []domain.SyncMutation{{ID: freshID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct}}}); err == nil {
		t.Fatal("expected insertRecord error")
	}
	store.insertRecordErr = nil

	store.updateRecordErr = errors.New("update rec err")
	if _, err := pushUC.Execute(ctx, domain.PushParams{Mutations: []domain.SyncMutation{{ID: testGroupID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct, BaseVersion: 1}}}); err == nil {
		t.Fatal("expected updateRecord error")
	}
	store.updateRecordErr = nil

	store.updateLatestSyncErr = errors.New("update latest err")
	if _, err := pushUC.Execute(ctx, domain.PushParams{Mutations: []domain.SyncMutation{{ID: freshID, RecordType: domain.RecordTypeIdentityGroup, Nonce: nonce, Ciphertext: ct}}}); err == nil {
		t.Fatal("expected updateLatestSync error")
	}
	store.updateLatestSyncErr = nil
}
