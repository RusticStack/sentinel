// Package route is the run feed's aggregate.
package route

import (
	"net/http"

	"sentinel-web/internal/aggregate"
)

func GET(w http.ResponseWriter, r *http.Request) { aggregate.Default().Feed(w, r) }
