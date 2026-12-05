package media

import (
	"context"
	"errors"
	"time"
)

const lifecyclePolicySubject = "lifecycle-policy"

// LifecyclePolicy records the deadlines to apply when creating future versions.
type LifecyclePolicy struct {
	Revision                  int64 `json:"revision"`
	UploadTTLSeconds          int   `json:"upload_ttl_seconds"`
	UnreferencedTTLSeconds    int   `json:"unreferenced_ttl_seconds"`
	PendingApprovalTTLSeconds int   `json:"pending_approval_ttl_seconds"`
}

func (p LifecyclePolicy) valid() bool {
	return p.Revision >= 0 && p.Revision <= maxPolicyRevision &&
		p.UploadTTLSeconds >= 60 && p.UnreferencedTTLSeconds >= p.UploadTTLSeconds &&
		p.PendingApprovalTTLSeconds >= p.UnreferencedTTLSeconds && p.PendingApprovalTTLSeconds <= 86400
}

func (s *Service) readLifecyclePolicy(tx Transaction) (LifecyclePolicy, error) {
	policy, err := tx.ReadLifecyclePolicy()
	if errors.Is(err, ErrNotFound) {
		return LifecyclePolicy{
			UploadTTLSeconds:          int(s.cfg.UploadTTL / time.Second),
			UnreferencedTTLSeconds:    int(s.cfg.UnreferencedTTL / time.Second),
			PendingApprovalTTLSeconds: int(s.cfg.PendingApprovalTTL / time.Second),
		}, nil
	}
	if err != nil {
		return LifecyclePolicy{}, err
	}
	if policy.Revision == 0 || !policy.valid() {
		return LifecyclePolicy{}, ErrUnavailable
	}
	return policy, nil
}

// BootstrapLifecyclePolicy imports the existing deployment lifetimes once.
func (s *Service) BootstrapLifecyclePolicy(ctx context.Context) error {
	ctx, finish, err := s.operation(ctx)
	if err != nil {
		return err
	}
	defer finish()
	return s.repo.Transaction(ctx, func(tx Transaction) error {
		if err := tx.Lock(lifecyclePolicySubject); err != nil {
			return err
		}
		policy, err := s.readLifecyclePolicy(tx)
		if err != nil || policy.Revision != 0 {
			return err
		}
		policy.Revision = 1
		return tx.SaveLifecyclePolicy(policy)
	})
}

func (s *Service) GetLifecyclePolicy(ctx context.Context, p Principal) (LifecyclePolicy, error) {
	ctx, finish, err := s.operation(ctx)
	if err != nil {
		return LifecyclePolicy{}, err
	}
	defer finish()
	if err = s.authorize(ctx, p, operationalPolicyAction, Access{}); err != nil {
		return LifecyclePolicy{}, err
	}
	var out LifecyclePolicy
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		var err error
		out, err = s.readLifecyclePolicy(tx)
		return err
	})
	return out, err
}

func (s *Service) SetLifecyclePolicy(ctx context.Context, p Principal, key string, in LifecyclePolicy) (LifecyclePolicy, error) {
	ctx, finish, err := s.operation(ctx)
	if err != nil {
		return LifecyclePolicy{}, err
	}
	defer finish()
	var out LifecyclePolicy
	err = s.mutation(ctx, p, operationalPolicyAction, lifecyclePolicySubject, key, in, func(Transaction) error {
		return s.authorize(ctx, p, operationalPolicyAction, Access{})
	}, func(tx Transaction) (any, error) {
		if !in.valid() {
			return nil, ErrInput
		}
		if err := tx.Lock(lifecyclePolicySubject); err != nil {
			return nil, err
		}
		current, err := s.readLifecyclePolicy(tx)
		if err != nil {
			return nil, err
		}
		if current.Revision != in.Revision || current.Revision == maxPolicyRevision {
			return nil, ErrConflict
		}
		in.Revision++
		if err := tx.SaveLifecyclePolicy(in); err != nil {
			return nil, err
		}
		if err := s.emit(ctx, tx, p, "media.lifecycle_policy.updated", lifecyclePolicySubject, in.Revision, "", nil); err != nil {
			return nil, err
		}
		return in, nil
	}, &out)
	return out, err
}

func (s *Service) setInitialDeadlines(v *Version, policy LifecyclePolicy) {
	now := s.now()
	uploadTTL, orphanTTL := s.cfg.UploadTTL, s.cfg.UnreferencedTTL
	if policy.Revision != 0 {
		uploadTTL = time.Duration(policy.UploadTTLSeconds) * time.Second
		orphanTTL = time.Duration(policy.UnreferencedTTLSeconds) * time.Second
		v.PendingApprovalTTLSeconds = policy.PendingApprovalTTLSeconds
	}
	v.ExpiresAt = now.Add(uploadTTL)
	v.RetainUntil = now.Add(orphanTTL)
}
