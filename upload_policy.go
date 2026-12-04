package media

import (
	"context"
	"slices"
)

// UploadLimits contains the current business constraints for one upload purpose.
type UploadLimits struct {
	AllowedTypes []string
	MaxSize      int64
}

// UploadLimitProvider is an optional extension of Authorizer. A false result
// with a nil error leaves the deployment profile in force for this purpose.
type UploadLimitProvider interface {
	UploadLimits(context.Context, string) (UploadLimits, bool, error)
}

func (s *Service) effectiveUploadLimits(ctx context.Context, purpose string, profile Profile) (UploadLimits, error) {
	limits := UploadLimits{AllowedTypes: slices.Clone(profile.AllowedTypes), MaxSize: profile.MaxSize}
	provider, ok := s.auth.(UploadLimitProvider)
	if !ok {
		return limits, nil
	}
	business, applies, err := provider.UploadLimits(ctx, purpose)
	if err != nil {
		return UploadLimits{}, ErrUnavailable
	}
	if !applies {
		return limits, nil
	}
	limits.AllowedTypes = slices.DeleteFunc(limits.AllowedTypes, func(value string) bool {
		return !slices.Contains(business.AllowedTypes, value)
	})
	limits.MaxSize = min(limits.MaxSize, business.MaxSize)
	if len(limits.AllowedTypes) == 0 || limits.MaxSize < 1 {
		return UploadLimits{}, ErrUnavailable
	}
	return limits, nil
}

func (s *Service) validateUploadLimits(ctx context.Context, in UploadRequest, profile Profile) error {
	limits, err := s.effectiveUploadLimits(ctx, in.Purpose, profile)
	if err != nil {
		return err
	}
	return limits.validate(in)
}

func (limits UploadLimits) validate(in UploadRequest) error {
	if !slices.Contains(limits.AllowedTypes, in.ContentType) {
		return ErrTypeNotAllowed
	}
	if in.Size > limits.MaxSize {
		return withLimit(ErrUploadTooLarge, limits.MaxSize)
	}
	return nil
}
