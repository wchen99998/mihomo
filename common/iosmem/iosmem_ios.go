//go:build ios && ios_ne

package iosmem

func init() {
	DefaultGate.SetBudget(DefaultPayloadBudgetBytes)
	DefaultGovernor.Configure(DefaultGoMemLimitBytes, DefaultGoGCPercent)
}
