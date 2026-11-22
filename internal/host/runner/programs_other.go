//go:build !linux && !freebsd

package runner

func platformTools() tools { return tools{programs: allPrograms} }
