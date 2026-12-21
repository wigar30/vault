package domain

import "errors"

var (
	ErrInvalidArgument     = errors.New("invalid argument")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrNotBootstrapped     = errors.New("vault not bootstrapped")
	ErrAlreadyBootstrapped = errors.New("vault already bootstrapped")
	ErrRateLimited         = errors.New("rate limited")
	ErrSyncResetRequired   = errors.New("sync reset required")
	ErrNotFound            = errors.New("not found")
	ErrPinWiped            = errors.New("pin wiped after max failed attempts")
)
