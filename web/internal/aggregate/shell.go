package aggregate

import (
	"fmt"
	"net/http"
	"slices"
	"sync"
)

// standing is what the sidebar says. It is read again with every change, so it carries counts and not what is counted.
type standing struct {
	Running *Part[running] `json:"running,omitzero"`
	// Waiting jobs by the code of their reason. The interface knows which of them waiting will not end.
	Waiting      *Part[map[string]int] `json:"waiting,omitzero"`
	Capacity     *Part[capacity]       `json:"capacity,omitzero"`
	Repositories *Part[repositories]   `json:"repositories,omitzero"`
}

type running struct {
	Count int  `json:"count"`
	More  bool `json:"more"`
}

type capacity struct {
	Workers int `json:"workers"`
	Offline int `json:"offline"`
	// Of the connected ones.
	BusyMillis int64 `json:"busy_millis"`
	AllMillis  int64 `json:"all_millis"`
}

type repositories struct {
	Repositories []struct {
		Repository place   `json:"repository"`
		Branch     *string `json:"branch"`
		State      *string `json:"state"`
		UsualMs    *int64  `json:"usual_ms"`
	} `json:"repositories"`
	Total int `json:"total"`
}

type runPage struct {
	Runs []struct{} `json:"runs"`
	Next *string    `json:"next"`
}

type queue struct {
	Jobs []struct {
		Reason struct {
			Code string `json:"code"`
		} `json:"reason"`
	} `json:"jobs"`
}

type workers struct {
	Pools []struct {
		// Only platform administrators are told it, and only they are told what everybody uses of a worker.
		Kind string `json:"kind"`
		// Another of the reader's organizations has a share of the pool too, and each answer has its own alone.
		Share   bool     `json:"share"`
		Workers []worker `json:"workers"`
	} `json:"pools"`
}

type worker struct {
	ID        string `json:"id"`
	Connected bool   `json:"connected"`
	Held      amount `json:"held"`
	Capacity  amount `json:"capacity"`
}

type amount struct {
	CPUMillis int64 `json:"cpu_millis"`
}

// Shell answers with the parts of the sidebar that `of` names, by the topics of the controller's changes.
func (s *Server) Shell(w http.ResponseWriter, r *http.Request) {
	s.answer(w, r, func(read *reader) (any, *Fault) {
		return read.standing(read.asked(r.URL.Query())), nil
	})
}

func (r *reader) standing(a asked) (out standing) {
	var group sync.WaitGroup
	ask := func(topic string, read func()) {
		if slices.Contains(a.of, topic) {
			group.Go(read)
		}
	}
	ask("runs", func() {
		page := part[runPage](r, a.narrow("/api/v1/runs?state=active&limit=100"))
		out.Running = &Part[running]{page.OK, running{len(page.Value.Runs), page.Value.Next != nil}, page.Error}
	})
	ask("repositories", func() {
		out.Repositories = new(part[repositories](r, a.narrow(fmt.Sprintf("/api/v1/repositories/summary?limit=%d", inSidebar))))
	})
	// A number that leaves out an organization would be a wrong one.
	if len(a.organizations) > 0 && a.fault() == nil {
		ask("queue", func() {
			out.Waiting = new(count(each[queue](r, a, fmt.Sprintf("/api/v1/queue?limit=%d&tenant=", maxWaiting))))
		})
		ask("workers", func() { out.Capacity = new(sum(each[workers](r, a, "/api/v1/workers?tenant="))) })
	}
	group.Wait()
	return out
}

func count(queues []ofOrganization[queue]) Part[map[string]int] {
	codes := map[string]int{}
	for _, answer := range queues {
		if !answer.OK {
			return Part[map[string]int]{Error: answer.Error}
		}
		for _, job := range answer.Value.Jobs {
			codes[job.Reason.Code]++
		}
	}
	return Part[map[string]int]{OK: true, Value: codes}
}

func sum(answers []ofOrganization[workers]) Part[capacity] {
	// A worker of a shared pool is in the answer of every organization that may use it.
	seen := map[string]worker{}
	for _, answer := range answers {
		if !answer.OK {
			return Part[capacity]{Error: answer.Error}
		}
		for _, pool := range answer.Value.Pools {
			for _, one := range pool.Workers {
				if known, again := seen[one.ID]; again && pool.Kind == "" {
					// Each answer has what that organization uses, and what it may use of the machine.
					one.Held.CPUMillis += known.Held.CPUMillis
					if pool.Share {
						one.Capacity.CPUMillis += known.Capacity.CPUMillis
					} else {
						one.Capacity.CPUMillis = max(one.Capacity.CPUMillis, known.Capacity.CPUMillis)
					}
				}
				seen[one.ID] = one
			}
		}
	}
	all := capacity{Workers: len(seen)}
	for _, one := range seen {
		if !one.Connected {
			all.Offline++
			continue
		}
		all.BusyMillis += one.Held.CPUMillis
		all.AllMillis += one.Capacity.CPUMillis
	}
	return Part[capacity]{OK: true, Value: all}
}
