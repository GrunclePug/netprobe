package ui

// page identifies a screen on the navigation stack. It also scopes key
// bindings.
type page int

const (
	pageSetup page = iota
	pageResults
	pageDetail
	pageHelp
	// pageInsert scopes the bindings of insert mode on the setup screen.
	// It is never on the stack.
	pageInsert
)

// frame is one entry on the navigation stack.
type frame struct {
	page    page
	results resultsModel // set for pageResults
	detail  detailModel  // set for pageDetail
}

// The navigation stack always has the setup screen at the bottom. Starting
// a scan pushes its results; opening a host pushes its details; help is
// pushed over anything. Probing a host pushes the setup screen again, and
// the probe's results replace that setup frame, so going back from them
// returns to the scan the probe started from.

func (m *Model) top() *frame {
	return &m.stack[len(m.stack)-1]
}

func (m Model) topPage() page {
	return m.stack[len(m.stack)-1].page
}

func (m *Model) push(f frame) {
	m.stack = append(m.stack, f)
}

// pop returns to the previous screen. The bottom setup screen stays.
func (m *Model) pop() {
	if len(m.stack) > 1 {
		m.stack = m.stack[:len(m.stack)-1]
	}
}

// home drops everything above the bottom setup screen.
func (m *Model) home() {
	m.stack = m.stack[:1]
}

// probing reports whether the setup screen on top was opened to probe a
// host from earlier results.
func (m Model) probing() bool {
	return m.topPage() == pageSetup && len(m.stack) > 1
}

// activeResults returns the topmost results: the ones on screen, or the
// ones under the details, help, or probe setup on top of them.
func (m *Model) activeResults() *resultsModel {
	for i := len(m.stack) - 1; i >= 0; i-- {
		if m.stack[i].page == pageResults {
			return &m.stack[i].results
		}
	}
	return nil
}

// resultsByID returns the results of the scan with the given id, if they
// are still on the stack.
func (m *Model) resultsByID(id int) *resultsModel {
	for i := range m.stack {
		if m.stack[i].page == pageResults && m.stack[i].results.id == id {
			return &m.stack[i].results
		}
	}
	return nil
}

// eachResults calls fn for every results frame on the stack.
func (m *Model) eachResults(fn func(r *resultsModel)) {
	for i := range m.stack {
		if m.stack[i].page == pageResults {
			fn(&m.stack[i].results)
		}
	}
}
