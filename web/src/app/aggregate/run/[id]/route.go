// Package route is the run page's aggregate.
package route

import (
	"net/http"

	"sentinel-web/internal/aggregate"
)

func GET(w http.ResponseWriter, r *http.Request) { aggregate.Default().Run(w, r) }
