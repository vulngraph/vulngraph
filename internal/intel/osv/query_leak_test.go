package osv

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A panic in fn unwinds QueryEach; the fetch pool's goroutines blocked on
// sending results must end with it rather than leak.
func TestQueryEach_PanickingConsumerLeaksNoGoroutine(t *testing.T) {
	f := &fakeOSV{vulnsByPkg: map[string][]string{}, records: map[string]string{}}
	var ids []string
	for i := range 100 {
		id := fmt.Sprintf("GHSA-%03d", i)
		ids = append(ids, id)
		f.records[id] = fmt.Sprintf(`{"id":%q}`, id)
	}
	f.vulnsByPkg["npm/small@1"] = ids[:1]
	f.vulnsByPkg["npm/big@1"] = ids
	c := newTestClient(f.server(t))
	poolGoroutines := func() int {
		buf := make([]byte, 1<<20)
		return strings.Count(string(buf[:runtime.Stack(buf, true)]), "osv.(*Client).fetchAll")
	}

	require.Panics(t, func() {
		_ = c.QueryEach(context.Background(), []Package{
			{Ecosystem: "npm", Name: "small", Version: "1"}, {Ecosystem: "npm", Name: "big", Version: "1"},
		}, time.Time{}, func(Answer) error {
			time.Sleep(100 * time.Millisecond) // let the pool fill and block on its sends
			panic("consumer bug")
		})
	})
	require.Eventually(t, func() bool { return poolGoroutines() == 0 }, 5*time.Second, 20*time.Millisecond,
		"the fetch pool's goroutines end with the pass")
}
