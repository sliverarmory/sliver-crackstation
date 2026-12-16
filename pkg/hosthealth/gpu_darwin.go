package hosthealth

import (
	"context"
	"math"
	"strconv"
	"sync"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

var platformProbes = gpuProbes{{read: appleGPUs}}

func appleGPUs(ctx context.Context) []device {
	if ctx.Err() == nil {
		if api := loadAGX(); api != nil {
			return api.devices(ctx)
		}
	}
	return nil
}

type agxAPI struct {
	matching     func(string) uintptr
	services     func(uint32, uintptr, *uint32) int32
	next         func(uint32) uint32
	release      func(uint32) int32
	id           func(uint32, *uint64) int32
	property     func(uint32, uintptr, uintptr, uint32) uintptr
	cfKey        func(uintptr, string, uint32) uintptr
	cfRelease    func(uintptr)
	cfType       func(uintptr) uintptr
	cfStringType func() uintptr
	cfDictType   func() uintptr
	cfNumberType func() uintptr
	cfString     func(uintptr, *byte, int, uint32) bool
	cfValue      func(uintptr, uintptr) uintptr
	cfNumber     func(uintptr, int, *float64) bool
}

func bindAGX[F any](lib uintptr, name string, target *F) bool {
	addr, err := purego.Dlsym(lib, name)
	if err != nil {
		return false
	}
	purego.RegisterFunc(target, addr)
	return true
}

// Keep the system frameworks loaded for as long as the bound functions live.
var loadAGX = sync.OnceValue(func() *agxAPI {
	const frameworks = "/System/Library/Frameworks/"
	io, err := purego.Dlopen(frameworks+"IOKit.framework/IOKit", purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		return nil
	}
	cf, err := purego.Dlopen(frameworks+"CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		return nil
	}
	var a agxAPI
	if !bindAGX(io, "IOServiceMatching", &a.matching) ||
		!bindAGX(io, "IOServiceGetMatchingServices", &a.services) ||
		!bindAGX(io, "IOIteratorNext", &a.next) ||
		!bindAGX(io, "IOObjectRelease", &a.release) ||
		!bindAGX(io, "IORegistryEntryGetRegistryEntryID", &a.id) ||
		!bindAGX(io, "IORegistryEntryCreateCFProperty", &a.property) ||
		!bindAGX(cf, "CFStringCreateWithCString", &a.cfKey) ||
		!bindAGX(cf, "CFRelease", &a.cfRelease) ||
		!bindAGX(cf, "CFGetTypeID", &a.cfType) ||
		!bindAGX(cf, "CFStringGetTypeID", &a.cfStringType) ||
		!bindAGX(cf, "CFDictionaryGetTypeID", &a.cfDictType) ||
		!bindAGX(cf, "CFNumberGetTypeID", &a.cfNumberType) ||
		!bindAGX(cf, "CFStringGetCString", &a.cfString) ||
		!bindAGX(cf, "CFDictionaryGetValue", &a.cfValue) ||
		!bindAGX(cf, "CFNumberGetValue", &a.cfNumber) {
		return nil
	}
	return &a
})

func (a *agxAPI) devices(ctx context.Context) []device {
	var iterator uint32
	match := a.matching("AGXAccelerator")
	// IOServiceGetMatchingServices consumes the matching dictionary.
	if match == 0 || a.services(0, match, &iterator) != 0 || iterator == 0 {
		return nil
	}
	defer a.release(iterator)
	var devices []device
	for range 16 {
		if ctx.Err() != nil {
			return nil
		}
		entry := a.next(iterator)
		if entry == 0 {
			break
		}
		var id uint64
		if a.id(entry, &id) == 0 && id != 0 {
			devices = append(devices, a.read(entry, "agx-"+strconv.FormatUint(id, 16)))
		}
		a.release(entry)
	}
	return devices
}

const agxUTF8 = 0x08000100 // kCFStringEncodingUTF8

func (a *agxAPI) get(entry uint32, name string) uintptr {
	key := a.cfKey(0, name, agxUTF8)
	if key == 0 {
		return 0
	}
	defer a.cfRelease(key)
	return a.property(entry, key, 0, 0)
}

func (a *agxAPI) read(entry uint32, id string) device {
	// Apple AGX uses a shared RAM pool with no fixed dedicated VRAM total.
	hw := &clientpb.GPUHardware{ID: id, Vendor: "Apple", Name: "Apple GPU", UnifiedMemory: new(true)}
	values := &clientpb.GPUMetricsValues{ID: id}
	if model := a.get(entry, "model"); model != 0 {
		defer a.cfRelease(model)
		var buf [256]byte
		if a.cfType(model) == a.cfStringType() && a.cfString(model, &buf[0], len(buf), agxUTF8) && buf[0] != 0 {
			hw.Name = unix.ByteSliceToString(buf[:])
		}
	}
	if stats := a.get(entry, "PerformanceStatistics"); stats != 0 {
		defer a.cfRelease(stats)
		if a.cfType(stats) == a.cfDictType() {
			values.UtilizationPercent = a.number(stats, "Device Utilization %", 100)
			values.MemoryUsedBytes = a.number(stats, "In use system memory", math.MaxInt64)
		}
	}
	return device{hardware: hw, values: values}
}

func (a *agxAPI) number(stats uintptr, name string, limit float64) *float64 {
	key := a.cfKey(0, name, agxUTF8)
	if key == 0 {
		return nil
	}
	defer a.cfRelease(key)
	// The dictionary owns this reference. Missing and invalid measurements
	// stay absent, including on older versions of the graphics driver.
	n := a.cfValue(stats, key)
	var v float64
	if n != 0 && a.cfType(n) == a.cfNumberType() && a.cfNumber(n, 6, &v) && v >= 0 && v <= limit {
		return &v
	}
	return nil
}
