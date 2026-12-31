package finalmask

import (
	"github.com/sagernet/sing-box/hiddify/finalmask/sudoku"

	"github.com/xtls/xray-core/transport/internet"
)

// Sudoku is the finalmask settings of sudoku, which Xray-core had up to v26.12.22 (infra/conf,
// Mozilla Public License 2.0). It is kept for the servers and profiles that use it.
type Sudoku struct {
	Password string `json:"password"`
	ASCII    string `json:"ascii"`

	CustomTable       string   `json:"customTable"`
	LegacyCustomTable string   `json:"custom_table"`
	CustomTables      []string `json:"customTables"`
	LegacyCustomSets  []string `json:"custom_tables"`

	PaddingMin       uint32 `json:"paddingMin"`
	LegacyPaddingMin uint32 `json:"padding_min"`
	PaddingMax       uint32 `json:"paddingMax"`
	LegacyPaddingMax uint32 `json:"padding_max"`
}

func (c *Sudoku) config() *sudoku.Config {
	customTable := c.CustomTable
	if customTable == "" {
		customTable = c.LegacyCustomTable
	}
	customTables := c.CustomTables
	if len(customTables) == 0 {
		customTables = c.LegacyCustomSets
	}

	paddingMin := c.PaddingMin
	if paddingMin == 0 {
		paddingMin = c.LegacyPaddingMin
	}
	paddingMax := c.PaddingMax
	if paddingMax == 0 {
		paddingMax = c.LegacyPaddingMax
	}

	return &sudoku.Config{
		Password:     c.Password,
		Ascii:        c.ASCII,
		CustomTable:  customTable,
		CustomTables: customTables,
		PaddingMin:   paddingMin,
		PaddingMax:   paddingMax,
	}
}

func (c *Sudoku) BuildTcpmask() (internet.TCPMask, error) { return c.config(), nil }

func (c *Sudoku) BuildUdpmask() (internet.UDPMask, error) { return c.config(), nil }
