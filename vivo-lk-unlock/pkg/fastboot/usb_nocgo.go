//go:build !cgo

package fastboot

import "errors"

var errNoCgoUSB = errors.New("当前静态无 CGO 版本仅支持离线命令 (patch / clean-vendor-boot / keygen)；如需直连 Fastboot USB，请开启 CGO 并链接 libusb-1.0 重新编译")

type USBDevice struct {
	Serial string
}

func OpenFastboot(wantSerial string) (*USBDevice, error) {
	return nil, errNoCgoUSB
}

func (d *USBDevice) Close() {}

func (d *USBDevice) Command(cmd string) (string, []byte, []string, error) {
	return "", nil, nil, errNoCgoUSB
}

func (d *USBDevice) Download(payload []byte) error {
	return errNoCgoUSB
}

func (d *USBDevice) GetInfoUnlock() (string, error) {
	return "", errNoCgoUSB
}
