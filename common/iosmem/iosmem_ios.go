//go:build ios && ios_ne

package iosmem

func init() {
	DefaultGovernor.SetBaseBudget(DefaultPayloadBudgetBytes)
	DefaultGovernor.Configure(DefaultGoMemLimitBytes, DefaultGoGCPercent)
}
