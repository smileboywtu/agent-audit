package app

import "errors"

var (
	ErrDashboardUnavailable = errors.New("dashboard unavailable")
	ErrReviewUnavailable    = errors.New("review unavailable")
	ErrReviewNotFound       = errors.New("review target not found")
)
