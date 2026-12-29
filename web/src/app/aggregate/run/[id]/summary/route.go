// Package route is the aggregate of a run's summary.
package route

import (
	"net/http"

	"sentinel-web/internal/aggregate"
)

func GET(w http.ResponseWriter, r *http.Request) { aggregate.Default().Details(w, r) }
