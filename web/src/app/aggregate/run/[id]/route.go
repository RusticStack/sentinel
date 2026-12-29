// Package route is the run page's aggregate: the run, its plan, and the job the page opens at.
package route

import (
	"net/http"

	"sentinel-web/internal/aggregate"
)

func GET(w http.ResponseWriter, r *http.Request) { aggregate.Default().Run(w, r) }
