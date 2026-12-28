// Package route is the aggregate of the pages about work.
package route

import (
	"net/http"

	"sentinel-web/internal/aggregate"
)

func GET(w http.ResponseWriter, r *http.Request) { aggregate.Default().Work(w, r) }
