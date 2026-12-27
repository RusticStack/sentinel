package aggregate

import (
	"encoding/json/jsontext"
	"fmt"
	"net/http"
	"sync"
)

// A page shows this many workers with what they ran. Those after them open on demand.
const maxWorkers = 64

type ran struct {
	Worker string `json:"worker"`
	Raw
}

// Workers answers with what each worker named by `of` ran in the last half hour.
func (s *Server) Workers(w http.ResponseWriter, r *http.Request) {
	s.answer(w, r, func(read *reader) (any, *Fault) {
		ids := r.URL.Query()["of"]
		if len(ids) > maxWorkers {
			return nil, &Fault{http.StatusBadRequest, "too_many_workers", fmt.Sprintf("More than %d workers are not read at once.", maxWorkers)}
		}
		out := make([]ran, len(ids))
		var group sync.WaitGroup
		for i, id := range ids {
			group.Go(func() { out[i] = ran{id, part[jsontext.Value](read, "/api/v1/workers/"+segment(id)+"/jobs")} })
		}
		group.Wait()
		return struct {
			Workers []ran `json:"workers"`
		}{out}, nil
	})
}
