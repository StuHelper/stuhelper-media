package media

import (
	"context"
	"errors"
	"slices"
)

const resourceMediaModule = "resources"

type PurposeUploadLimits struct {
	AllowedTypes []string `json:"allowed_types"`
	MaxSize      int64    `json:"max_size"`
}

type PurposePolicy struct {
	Revision int64 `json:"revision"`
	PurposeUploadLimits
}

type PurposePolicyView struct {
	Purpose string              `json:"purpose"`
	Module  string              `json:"module"`
	Policy  PurposePolicy       `json:"policy"`
	Limits  PurposeUploadLimits `json:"limits"`
}

type PurposePolicyViewList struct {
	Items []PurposePolicyView `json:"items"`
}

func purposeCeilings(profile Profile) PurposeUploadLimits {
	return PurposeUploadLimits{AllowedTypes: slices.Clone(profile.AllowedTypes), MaxSize: profile.MaxSize}
}

func (limits PurposeUploadLimits) valid() bool {
	if len(limits.AllowedTypes) == 0 || len(limits.AllowedTypes) > 32 || limits.MaxSize < 1 || limits.MaxSize > 1<<30 {
		return false
	}
	for i, value := range limits.AllowedTypes {
		if !supportedType(value) || slices.Contains(limits.AllowedTypes[:i], value) {
			return false
		}
	}
	return true
}

func (limits PurposeUploadLimits) within(ceiling PurposeUploadLimits) bool {
	return limits.valid() && limits.MaxSize <= ceiling.MaxSize && slicesContainsAll(ceiling.AllowedTypes, limits.AllowedTypes)
}

func slicesContainsAll(base, wanted []string) bool {
	for _, value := range wanted {
		if !slices.Contains(base, value) {
			return false
		}
	}
	return true
}

func (s *Service) readPurposePolicy(tx Transaction, purpose string, profile Profile) (PurposePolicy, error) {
	policy, err := tx.ReadPurposePolicy(purpose)
	if errors.Is(err, ErrNotFound) {
		return PurposePolicy{PurposeUploadLimits: purposeCeilings(profile)}, nil
	}
	if err != nil {
		return PurposePolicy{}, err
	}
	if policy.Revision < 1 || !policy.PurposeUploadLimits.valid() {
		return PurposePolicy{}, ErrUnavailable
	}
	return policy, nil
}

func applyPurposeCeilings(policy PurposePolicy, profile Profile) (PurposePolicy, error) {
	policy.AllowedTypes = slices.DeleteFunc(slices.Clone(policy.AllowedTypes), func(value string) bool {
		return !slices.Contains(profile.AllowedTypes, value)
	})
	policy.MaxSize = min(policy.MaxSize, profile.MaxSize)
	if len(policy.AllowedTypes) == 0 {
		return PurposePolicy{}, ErrUnavailable
	}
	return policy, nil
}

func (s *Service) ListPurposePolicies(ctx context.Context, p Principal) (PurposePolicyViewList, error) {
	ctx, done, err := s.operation(ctx)
	if err != nil {
		return PurposePolicyViewList{}, err
	}
	defer done()
	if err := s.authorize(ctx, p, operationalPolicyAction, Access{}); err != nil {
		return PurposePolicyViewList{}, err
	}
	var names []string
	for name, profile := range s.cfg.Profiles {
		if profile.Module != resourceMediaModule {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	out := PurposePolicyViewList{Items: make([]PurposePolicyView, 0, len(names))}
	err = s.repo.Transaction(ctx, func(tx Transaction) error {
		for _, name := range names {
			profile := s.cfg.Profiles[name]
			policy, err := s.readPurposePolicy(tx, name, profile)
			if err != nil {
				return err
			}
			policy, err = applyPurposeCeilings(policy, profile)
			if err != nil {
				return err
			}
			out.Items = append(out.Items, PurposePolicyView{Purpose: name, Module: profile.Module, Policy: policy, Limits: purposeCeilings(profile)})
		}
		return nil
	})
	return out, err
}

func (s *Service) SetPurposePolicy(ctx context.Context, p Principal, purpose, key string, in PurposePolicy) (PurposePolicyView, error) {
	ctx, done, err := s.operation(ctx)
	if err != nil {
		return PurposePolicyView{}, err
	}
	defer done()
	var out PurposePolicyView
	subject := "upload-purpose:" + purpose
	err = s.mutation(ctx, p, operationalPolicyAction, subject, key, in, func(Transaction) error {
		return s.authorize(ctx, p, operationalPolicyAction, Access{})
	}, func(tx Transaction) (any, error) {
		profile, ok := s.cfg.Profiles[purpose]
		if !ok || profile.Module == resourceMediaModule || in.Revision < 0 || in.Revision >= maxPolicyRevision ||
			!in.PurposeUploadLimits.within(purposeCeilings(profile)) {
			return nil, ErrInput
		}
		if err := tx.Lock(subject); err != nil {
			return nil, err
		}
		current, err := s.readPurposePolicy(tx, purpose, profile)
		if err != nil {
			return nil, err
		}
		if in.Revision != current.Revision {
			return nil, ErrConflict
		}
		in.Revision++
		if err := tx.SavePurposePolicy(purpose, in); err != nil {
			return nil, err
		}
		if err := s.emit(ctx, tx, p, "media.upload_purpose_policy.updated", subject, in.Revision, "", nil); err != nil {
			return nil, err
		}
		return PurposePolicyView{Purpose: purpose, Module: profile.Module, Policy: in, Limits: purposeCeilings(profile)}, nil
	}, &out)
	return out, err
}
