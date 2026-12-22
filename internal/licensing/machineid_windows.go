//go:build windows

package licensing

import "golang.org/x/sys/windows/registry"

func readOSMachineID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE)
	if err != nil {
		return "win-unknown-machine-guid"
	}
	defer k.Close()
	guid, _, err := k.GetStringValue("MachineGuid")
	if err != nil || guid == "" {
		return "win-unknown-machine-guid"
	}
	return guid
}
