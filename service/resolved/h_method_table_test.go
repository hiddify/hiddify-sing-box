//go:build linux

package resolved

import (
	"reflect"
	"testing"

	"github.com/godbus/dbus/v5"
)

// Every method dbus.Conn.Export would have exported is in the table.
func TestMethodTableIsComplete(t *testing.T) {
	manager := (*resolve1Manager)(nil)
	table := manager.methodTable()
	typ := reflect.TypeOf(manager)
	exported := 0
	for i := 0; i < typ.NumMethod(); i++ {
		method := typ.Method(i)
		out := method.Type.NumOut()
		if out == 0 || method.Type.Out(out-1) != reflect.TypeOf((*dbus.Error)(nil)) {
			continue
		}
		exported++
		if table[method.Name] == nil {
			t.Errorf("%s is missing", method.Name)
		}
	}
	if exported != len(table) {
		t.Errorf("table has %d methods, want %d", len(table), exported)
	}
}
