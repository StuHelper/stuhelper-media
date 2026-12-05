package media

import (
	"context"
	"errors"
)

const (
	operationalPolicyAction  = "media.policy.manage"
	operationalPolicySubject = "operational-policy"
	maxPolicyRevision        = 9007199254740991
)

// OperationalLimits are file and archive admission limits.
type OperationalLimits struct {
	MaxOpenUploads   int   `json:"max_open_uploads"`
	MaxFilesPerOwner int   `json:"max_files_per_owner"`
	MaxVersions      int   `json:"max_versions"`
	MaxArchiveFiles  int   `json:"max_archive_files"`
	MaxArchiveBytes  int64 `json:"max_archive_bytes"`
}

type OperationalPolicy struct {
	Revision int64 `json:"revision"`
	OperationalLimits
}

type OperationalPolicyView struct {
	Policy OperationalPolicy `json:"policy"`
	Limits OperationalLimits `json:"limits"`
}

func (s *Service) operationalCeiling() OperationalLimits {
	return OperationalLimits{
		MaxOpenUploads:   s.cfg.MaxOpenUploads,
		MaxFilesPerOwner: s.cfg.MaxFilesPerOwner,
		MaxVersions:      s.cfg.MaxVersions,
		MaxArchiveFiles:  s.cfg.MaxArchiveFiles,
		MaxArchiveBytes:  s.cfg.MaxArchiveBytes,
	}
}

func (l OperationalLimits) positive() bool {
	return l.MaxOpenUploads > 0 && l.MaxFilesPerOwner > 0 && l.MaxVersions > 0 &&
		l.MaxArchiveFiles > 0 && l.MaxArchiveBytes > 0
}

func (l OperationalLimits) within(maximum OperationalLimits) OperationalLimits {
	return OperationalLimits{
		MaxOpenUploads:   min(l.MaxOpenUploads, maximum.MaxOpenUploads),
		MaxFilesPerOwner: min(l.MaxFilesPerOwner, maximum.MaxFilesPerOwner),
		MaxVersions:      min(l.MaxVersions, maximum.MaxVersions),
		MaxArchiveFiles:  min(l.MaxArchiveFiles, maximum.MaxArchiveFiles),
		MaxArchiveBytes:  min(l.MaxArchiveBytes, maximum.MaxArchiveBytes),
	}
}

func (s *Service) readOperationalPolicy(tx Transaction) (OperationalPolicy, error) {
	limits := s.operationalCeiling()
	policy, err := tx.ReadOperationalPolicy()
	if errors.Is(err, ErrNotFound) {
		return OperationalPolicy{OperationalLimits: limits}, nil
	}
	if err != nil {
		return OperationalPolicy{}, err
	}
	if policy.Revision < 1 || policy.Revision > maxPolicyRevision || !policy.OperationalLimits.positive() {
		return OperationalPolicy{}, ErrUnavailable
	}
	policy.OperationalLimits = policy.OperationalLimits.within(limits)
	return policy, nil
}

// BootstrapOperationalPolicy imports deployment values on first assembly.
func (s *Service) BootstrapOperationalPolicy(ctx context.Context) error {
	ctx, finish, err := s.operation(ctx)
	if err != nil {
		return err
	}
	defer finish()
	return s.repo.Transaction(ctx, func(tx Transaction) error {
		if err := tx.Lock(operationalPolicySubject); err != nil {
			return err
		}
		policy, err := s.readOperationalPolicy(tx)
		if err != nil || policy.Revision != 0 {
			return err
		}
		policy.Revision = 1
		return tx.SaveOperationalPolicy(policy)
	})
}

func (s *Service) currentOperationalPolicy(ctx context.Context) (OperationalPolicy, error) {
	var out OperationalPolicy
	err := s.repo.Transaction(ctx, func(tx Transaction) error {
		var err error
		out, err = s.readOperationalPolicy(tx)
		return err
	})
	return out, err
}

func (s *Service) GetOperationalPolicy(ctx context.Context, p Principal) (OperationalPolicyView, error) {
	ctx, finish, err := s.operation(ctx)
	if err != nil {
		return OperationalPolicyView{}, err
	}
	defer finish()
	if err := s.authorize(ctx, p, operationalPolicyAction, Access{}); err != nil {
		return OperationalPolicyView{}, err
	}
	policy, err := s.currentOperationalPolicy(ctx)
	if err != nil {
		return OperationalPolicyView{}, err
	}
	return OperationalPolicyView{Policy: policy, Limits: s.operationalCeiling()}, nil
}

func (s *Service) SetOperationalPolicy(ctx context.Context, p Principal, key string, in OperationalPolicy) (OperationalPolicy, error) {
	ctx, finish, err := s.operation(ctx)
	if err != nil {
		return OperationalPolicy{}, err
	}
	defer finish()
	var out OperationalPolicy
	err = s.mutation(ctx, p, operationalPolicyAction, operationalPolicySubject, key, in, func(Transaction) error {
		return s.authorize(ctx, p, operationalPolicyAction, Access{})
	}, func(tx Transaction) (any, error) {
		if !in.OperationalLimits.positive() || in.OperationalLimits.within(s.operationalCeiling()) != in.OperationalLimits ||
			in.Revision < 0 || in.Revision > maxPolicyRevision {
			return nil, ErrInput
		}
		if err := tx.Lock(operationalPolicySubject); err != nil {
			return nil, err
		}
		current, err := s.readOperationalPolicy(tx)
		if err != nil {
			return nil, err
		}
		if in.Revision != current.Revision || current.Revision == maxPolicyRevision {
			return nil, ErrConflict
		}
		in.Revision++
		if err := tx.SaveOperationalPolicy(in); err != nil {
			return nil, err
		}
		if err := s.emit(ctx, tx, p, "media.operational_policy.updated", operationalPolicySubject, in.Revision, "", nil); err != nil {
			return nil, err
		}
		return in, nil
	}, &out)
	return out, err
}

// CurrentArchiveLimits is the trusted host port for admitting new packages.
func (s *Service) CurrentArchiveLimits(ctx context.Context) (int, int64, error) {
	ctx, finish, err := s.operation(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer finish()
	policy, err := s.currentOperationalPolicy(ctx)
	return policy.MaxArchiveFiles, policy.MaxArchiveBytes, err
}
