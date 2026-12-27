package tor

import (
	"context"
	"net"
	"os"
	"os/exec"
	"slices"
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/cretz/bine/process"
)

// torProcess runs the tor program. Unlike the one of bine, its Start waits until tor wrote its control port:
// bine reads the file for two seconds only, which a slow or busy machine does not make.
type torProcess struct {
	*exec.Cmd
	ctx      context.Context
	portFile string
	done     chan struct{}
	err      error
}

// newTorProcess makes the process; ctx kills it.
func newTorProcess(ctx context.Context, exePath string, args []string) *torProcess {
	if exePath == "" {
		exePath = "tor"
	}
	p := &torProcess{Cmd: exec.CommandContext(ctx, exePath, args...), ctx: ctx, done: make(chan struct{})}
	p.Stdout, p.Stderr = os.Stdout, os.Stderr
	if i := slices.Index(args, "--ControlPortWriteToFile"); i >= 0 && i+1 < len(args) {
		p.portFile = args[i+1]
	}
	return p
}

func (p *torProcess) Start() error {
	err := p.Cmd.Start()
	if err != nil {
		p.err = err
		close(p.done)
		return err
	}
	go func() {
		p.err = p.Cmd.Wait()
		close(p.done)
	}()
	if p.portFile == "" {
		return nil
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		content, err := os.ReadFile(p.portFile)
		if err == nil {
			_, err = process.ControlPortFromFileContents(string(content))
			if err == nil {
				return nil
			}
		}
		select {
		case <-p.done:
			return E.Cause(p.exitError(), "tor ended while starting")
		case <-p.ctx.Done():
			<-p.done // bine removes a temporary data directory next
			return context.Cause(p.ctx)
		case <-ticker.C:
		}
	}
}

// Wait can be called more than once, also after the process ended.
func (p *torProcess) Wait() error {
	<-p.done
	return p.err
}

func (p *torProcess) exitError() error {
	if p.err != nil {
		return p.err
	}
	return E.New("exit status 0")
}

func (p *torProcess) EmbeddedControlConn() (net.Conn, error) {
	return nil, process.ErrControlConnUnsupported
}
