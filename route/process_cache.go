package route

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
)

type processCacheKey struct {
	Network     string
	Source      netip.AddrPort
	Destination netip.AddrPort
	Level       process.FindLevel
}

type processCacheEntry struct {
	result *adapter.ConnectionOwner
	err    error
}

func (r *Router) findProcessInfoCached(finder *processFinder, ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level process.FindLevel) (*adapter.ConnectionOwner, error) { //H: the finder of now
	key := processCacheKey{
		Network:     network,
		Source:      source,
		Destination: destination,
		Level:       level,
	}
	if entry, ok := finder.cache.Get(key); ok { //H
		return entry.result, entry.err
	}
	result, err := process.FindProcessInfo(finder.searcher, ctx, network, source, destination, level) //H
	finder.cache.Add(key, processCacheEntry{result: result, err: err})                                //H
	return result, err
}

func (r *Router) searchProcessInfo(ctx context.Context, metadata *adapter.InboundContext) {
	finder := r.processFinder.Load()                  //H
	if finder == nil || metadata.ProcessInfo != nil { //H
		return
	}
	level := r.findProcessLevel()
	if level == process.FindLevelNone || !r.isLocalSource(metadata.Source.Addr) {
		return
	}
	var originDestination netip.AddrPort
	if metadata.OriginDestination.IsValid() {
		originDestination = metadata.OriginDestination.AddrPort()
	} else if metadata.Destination.IsIP() {
		originDestination = metadata.Destination.AddrPort()
	}
	processInfo, err := r.findProcessInfoCached(finder, ctx, metadata.Network, metadata.Source.AddrPort(), originDestination, level)
	if err != nil {
		r.logger.InfoContext(ctx, "failed to search process: ", err)
		return
	}
	metadata.ProcessInfo = processInfo
	if len(processInfo.ProcessPaths) > 0 {
		processPath := strings.Join(processInfo.ProcessPaths, ", ")
		if processInfo.UserName != "" {
			r.logger.InfoContext(ctx, "found process path: ", processPath, ", user: ", processInfo.UserName)
		} else if processInfo.UserId != -1 {
			r.logger.InfoContext(ctx, "found process path: ", processPath, ", user id: ", processInfo.UserId)
		} else {
			r.logger.InfoContext(ctx, "found process path: ", processPath)
		}
		if len(processInfo.PackageNames) > 0 { //H: a Flatpak app id on Linux
			r.logger.InfoContext(ctx, "found package name: ", strings.Join(processInfo.PackageNames, ", ")) //H
		} //H
		return
	}
	if len(processInfo.PackageNames) > 0 {
		r.logger.InfoContext(ctx, "found package name: ", strings.Join(processInfo.PackageNames, ", "))
		return
	}
	if processInfo.UserId != -1 {
		if processInfo.UserName != "" {
			r.logger.InfoContext(ctx, "found user: ", processInfo.UserName)
		} else {
			r.logger.InfoContext(ctx, "found user id: ", processInfo.UserId)
		}
	}
}

func (r *Router) isLocalSource(source netip.Addr) bool {
	if source.IsLoopback() {
		return true
	}
	if r.platformInterface != nil {
		if slices.Contains(r.platformInterface.MyInterfaceAddress(), source) {
			return true
		}
	}
	for _, netInterface := range r.network.InterfaceFinder().Interfaces() {
		for _, prefix := range netInterface.Addresses {
			if prefix.Addr() == source {
				return true
			}
		}
	}
	return false
}
