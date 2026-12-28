package aggregate

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
)

// capacity is what the reader's workers can do and do. The sidebar and the pages both say it, so it is counted here
// and nowhere else. A worker's cores count while it is connected and can run jobs: one that is draining or held off
// has them with the jobs on them, one that is offline or cannot run jobs has none.
type capacity struct {
	Workers int `json:"workers"`
	Offline int `json:"offline"`
	// Connected, and unable to run a job. Only platform administrators are told.
	Unfit      int   `json:"unfit"`
	BusyMillis int64 `json:"busy_millis"`
	AllMillis  int64 `json:"all_millis"`
}

func (c *capacity) add(connected, ready bool, held, all amount) {
	c.Workers++
	switch {
	case !connected:
		c.Offline++
	case !ready:
		c.Unfit++
	default:
		c.BusyMillis += held.CPUMillis
		// A limit that was lowered takes nothing from the jobs that run.
		c.AllMillis += max(all.CPUMillis, held.CPUMillis)
	}
}

type amount struct {
	CPUMillis int64 `json:"cpu_millis"`
}

type workers struct {
	Pools []struct {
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

// capacityOf is that of a member's organizations: what their own jobs use.
func capacityOf(answers []ofOrganization[workers]) Part[capacity] {
	// A worker of a shared pool is in the answer of every organization that may use it. Each answer has what that
	// organization uses, and what it may use of the machine.
	seen := map[string]worker{}
	for _, answer := range answers {
		if !answer.OK {
			return Part[capacity]{Error: answer.Error}
		}
		for _, pool := range answer.Value.Pools {
			for _, one := range pool.Workers {
				if known, again := seen[one.ID]; again {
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
	var all capacity
	for _, one := range seen {
		all.add(one.Connected, true, one.Held, one.Capacity)
	}
	return Part[capacity]{OK: true, Value: all}
}

// decoded reads the answers that are passed on as they came.
func decoded[T any](raw []ofOrganization[jsontext.Value]) []ofOrganization[T] {
	answers := make([]ofOrganization[T], len(raw))
	for i, each := range raw {
		answers[i] = ofOrganization[T]{each.Organization, Part[T]{OK: each.OK, Error: each.Error}}
		if each.OK && json.Unmarshal(each.Value, &answers[i].Value) != nil {
			answers[i].Part = Part[T]{Error: unreadable}
		}
	}
	return answers
}

// host is the platform's own record of a worker.
type host struct {
	Connected bool `json:"connected"`
	Ready     bool `json:"ready"`
	Outdated  bool `json:"outdated"`
	Host      struct {
		// Its size, or the limit that an administrator set below it.
		Effective amount `json:"effective"`
		Reserved  amount `json:"reserved"`
	} `json:"host"`
}

func (r *reader) hosts() Part[[]host] {
	answer := part[struct {
		Workers []host `json:"workers"`
	}](r, "/api/v1/admin/workers")
	return Part[[]host]{answer.OK, answer.Value.Workers, answer.Error}
}

// capacityOfAll is that of the whole deployment, for platform administrators.
func capacityOfAll(hosts Part[[]host]) Part[capacity] {
	if !hosts.OK {
		return Part[capacity]{Error: hosts.Error}
	}
	var all capacity
	for _, one := range hosts.Value {
		all.add(one.Connected, one.Ready, one.Host.Reserved, one.Host.Effective)
	}
	return Part[capacity]{OK: true, Value: all}
}
