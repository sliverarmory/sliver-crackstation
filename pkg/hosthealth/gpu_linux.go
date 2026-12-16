package hosthealth

import "context"

var platformProbes = gpuProbes{
	{read: func(ctx context.Context) []device { return linuxGPUs(ctx, "/sys") }},
	{read: nvidiaGPUs},
}
