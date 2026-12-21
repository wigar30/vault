package httpadapter

import (
	"github.com/gofiber/fiber/v3"

	"vault/internal/domain"
	vaultv1 "vault/internal/infra/gen/proto/vault/v1"
	"vault/internal/usecase"
)

type SyncHandler struct {
	pull *usecase.PullDeltaUsecase
	push *usecase.PushMutationsUsecase
}

func NewSyncHandler(pull *usecase.PullDeltaUsecase, push *usecase.PushMutationsUsecase) *SyncHandler {
	return &SyncHandler{pull: pull, push: push}
}

func toProtoRecord(r domain.VaultRecord) *vaultv1.EncryptedRecord {
	var deletedUnix int64
	if r.DeletedAt != nil {
		deletedUnix = r.DeletedAt.Unix()
	}
	return &vaultv1.EncryptedRecord{
		Id:                 r.ID,
		RecordType:         vaultv1.RecordType(r.RecordType),
		ParentId:           r.ParentID,
		IdentityBlindIndex: r.IdentityBlindIndex,
		Ciphertext:         r.Ciphertext,
		Nonce:              r.Nonce,
		AadVersion:         r.AADVersion,
		Version:            r.Version,
		SyncVersion:        r.SyncVersion,
		IsDeleted:          r.IsDeleted,
		DeletedAtUnix:      deletedUnix,
		CreatedAtUnix:      r.CreatedAt.Unix(),
		UpdatedAtUnix:      r.UpdatedAt.Unix(),
	}
}

func (h *SyncHandler) Pull(c fiber.Ctx) error {
	var req vaultv1.PullDeltaRequest
	if err := ReadProto(c, &req); err != nil {
		return WriteProtoError(c, err, 0)
	}

	res, err := h.pull.Execute(c.Context(), domain.PullParams{
		SinceSyncVersion:     req.SinceSyncVersion,
		IdentityBlindIndexes: req.IdentityBlindIndexes,
		IncludeChangeHistory: req.IncludeChangeHistory,
		Limit:                req.Limit,
	})
	if err != nil {
		return WriteProtoError(c, err, 0)
	}

	recs := make([]*vaultv1.EncryptedRecord, 0, len(res.Records))
	for _, r := range res.Records {
		recs = append(recs, toProtoRecord(r))
	}

	return WriteProto(c, fiber.StatusOK, &vaultv1.PullDeltaResponse{
		Records:               recs,
		PageCursorSyncVersion: res.PageCursorSyncVersion,
		LatestSyncVersion:     res.LatestSyncVersion,
		HasMore:               res.HasMore,
	})
}

func (h *SyncHandler) Push(c fiber.Ctx) error {
	var req vaultv1.PushMutationsRequest
	if err := ReadProto(c, &req); err != nil {
		return WriteProtoError(c, err, 0)
	}

	muts := make([]domain.SyncMutation, 0, len(req.Mutations))
	for _, m := range req.Mutations {
		muts = append(muts, domain.SyncMutation{
			ID:                 m.Id,
			RecordType:         domain.RecordType(m.RecordType),
			ParentID:           m.ParentId,
			IdentityBlindIndex: m.IdentityBlindIndex,
			Ciphertext:         m.Ciphertext,
			Nonce:              m.Nonce,
			AADVersion:         m.AadVersion,
			BaseVersion:        m.BaseVersion,
			IsDeleted:          m.IsDeleted,
		})
	}

	res, err := h.push.Execute(c.Context(), domain.PushParams{
		Mutations:   muts,
		AtomicBatch: req.AtomicBatch,
	})
	if err != nil {
		return WriteProtoError(c, err, 0)
	}

	applied := make([]*vaultv1.AppliedMutation, 0, len(res.Applied))
	for _, a := range res.Applied {
		applied = append(applied, &vaultv1.AppliedMutation{
			Id:             a.ID,
			NewVersion:     a.NewVersion,
			NewSyncVersion: a.NewSyncVersion,
		})
	}

	conflicts := make([]*vaultv1.ConflictItem, 0, len(res.Conflicts))
	for _, cf := range res.Conflicts {
		item := &vaultv1.ConflictItem{
			Id:              cf.ID,
			ExpectedVersion: cf.ExpectedVersion,
			Reason:          vaultv1.ConflictReason(cf.Reason),
		}
		if cf.ServerRecord != nil {
			item.ServerRecord = toProtoRecord(*cf.ServerRecord)
		}
		conflicts = append(conflicts, item)
	}

	return WriteProto(c, fiber.StatusOK, &vaultv1.PushMutationsResponse{
		Applied:           applied,
		Conflicts:         conflicts,
		LatestSyncVersion: res.LatestSyncVersion,
	})
}
