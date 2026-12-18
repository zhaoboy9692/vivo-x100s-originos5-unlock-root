//go:build cgo

package fastboot

/*
#cgo pkg-config: libusb-1.0
#include <libusb.h>
#include <stdlib.h>

static int fb_find_device(
    libusb_context *ctx,
    const char *want_serial,
    libusb_device_handle **out_handle,
    uint8_t *out_iface,
    uint8_t *out_ep_in,
    uint8_t *out_ep_out,
    char *out_serial,
    int out_serial_cap
) {
    libusb_device **list = NULL;
    ssize_t cnt = libusb_get_device_list(ctx, &list);
    if (cnt < 0) return (int)cnt;

    int found = LIBUSB_ERROR_NO_DEVICE;
    for (ssize_t i = 0; i < cnt; i++) {
        libusb_device *dev = list[i];
        struct libusb_device_descriptor desc;
        if (libusb_get_device_descriptor(dev, &desc) != 0) continue;

        struct libusb_config_descriptor *cfg = NULL;
        if (libusb_get_active_config_descriptor(dev, &cfg) != 0) continue;

        for (uint8_t if_idx = 0; if_idx < cfg->bNumInterfaces; if_idx++) {
            const struct libusb_interface *iface = &cfg->interface[if_idx];
            for (int alt = 0; alt < iface->num_altsetting; alt++) {
                const struct libusb_interface_descriptor *altd = &iface->altsetting[alt];
                // Standard Android Fastboot interface: Class=0xff, SubClass=0x42, Protocol=0x03
                if (altd->bInterfaceClass == 0xff &&
                    altd->bInterfaceSubClass == 0x42 &&
                    altd->bInterfaceProtocol == 0x03) {
                    uint8_t ep_in = 0, ep_out = 0;
                    for (uint8_t e = 0; e < altd->bNumEndpoints; e++) {
                        const struct libusb_endpoint_descriptor *ep = &altd->endpoint[e];
                        if ((ep->bmAttributes & 0x03) == LIBUSB_TRANSFER_TYPE_BULK) {
                            if (ep->bEndpointAddress & LIBUSB_ENDPOINT_IN) {
                                if (ep_in == 0) ep_in = ep->bEndpointAddress;
                            } else {
                                if (ep_out == 0) ep_out = ep->bEndpointAddress;
                            }
                        }
                    }
                    if (ep_in == 0 || ep_out == 0) continue;

                    libusb_device_handle *h = NULL;
                    int r = libusb_open(dev, &h);
                    if (r != 0) continue;

                    char ser[128] = {0};
                    if (desc.iSerialNumber != 0) {
                        libusb_get_string_descriptor_ascii(h, desc.iSerialNumber, (unsigned char *)ser, sizeof(ser));
                    }
                    if (want_serial != NULL && want_serial[0] != '\0') {
                        int match = 1;
                        for (int k = 0;; k++) {
                            if (want_serial[k] != ser[k]) { match = 0; break; }
                            if (want_serial[k] == '\0') break;
                        }
                        if (!match) {
                            libusb_close(h);
                            continue;
                        }
                    }

                    libusb_set_auto_detach_kernel_driver(h, 1);
                    r = libusb_claim_interface(h, altd->bInterfaceNumber);
                    if (r != 0) {
                        libusb_close(h);
                        found = r;
                        continue;
                    }

                    *out_handle = h;
                    *out_iface = altd->bInterfaceNumber;
                    *out_ep_in = ep_in;
                    *out_ep_out = ep_out;
                    if (out_serial && out_serial_cap > 0) {
                        int k = 0;
                        for (; k < out_serial_cap - 1 && ser[k] != '\0'; k++) out_serial[k] = ser[k];
                        out_serial[k] = '\0';
                    }
                    found = 0;
                    break;
                }
            }
            if (found == 0) break;
        }
        libusb_free_config_descriptor(cfg);
        if (found == 0) break;
    }
    libusb_free_device_list(list, 1);
    return found;
}
*/
import "C"

import (
	"fmt"
	"strconv"
	"strings"
	"unsafe"
)

// USBDevice 表示一个已独占打开的 Fastboot USB 设备
type USBDevice struct {
	ctx    *C.libusb_context
	handle *C.libusb_device_handle
	iface  C.uint8_t
	epIn   C.uint8_t
	epOut  C.uint8_t
	Serial string
}

// OpenFastboot 打开 Fastboot USB 设备（serial 为空时匹配第一台 Fastboot 设备）
func OpenFastboot(serial string) (*USBDevice, error) {
	var ctx *C.libusb_context
	if rc := C.libusb_init(&ctx); rc != 0 {
		return nil, fmt.Errorf("libusb_init failed: %s", C.GoString(C.libusb_error_name(rc)))
	}

	var cSerial *C.char
	if serial != "" {
		cSerial = C.CString(serial)
		defer C.free(unsafe.Pointer(cSerial))
	}

	var h *C.libusb_device_handle
	var iface, epIn, epOut C.uint8_t
	serBuf := make([]byte, 128)
	rc := C.fb_find_device(ctx, cSerial, &h, &iface, &epIn, &epOut, (*C.char)(unsafe.Pointer(&serBuf[0])), C.int(len(serBuf)))
	if rc != 0 {
		C.libusb_exit(ctx)
		return nil, fmt.Errorf("failed to open fastboot USB device: %s (ensure device is in bootloader fastboot mode and not held by another process)", C.GoString(C.libusb_error_name(rc)))
	}

	actualSer := strings.TrimRight(string(serBuf), "\x00")
	return &USBDevice{
		ctx:    ctx,
		handle: h,
		iface:  iface,
		epIn:   epIn,
		epOut:  epOut,
		Serial: actualSer,
	}, nil
}

func (d *USBDevice) Close() {
	if d.handle != nil {
		C.libusb_release_interface(d.handle, C.int(d.iface))
		C.libusb_close(d.handle)
		d.handle = nil
	}
	if d.ctx != nil {
		C.libusb_exit(d.ctx)
		d.ctx = nil
	}
}

func (d *USBDevice) bulkWrite(data []byte, timeoutMs int) error {
	off := 0
	for off < len(data) {
		var transferred C.int
		rc := C.libusb_bulk_transfer(
			d.handle,
			d.epOut,
			(*C.uchar)(unsafe.Pointer(&data[off])),
			C.int(len(data)-off),
			&transferred,
			C.uint(timeoutMs),
		)
		if rc != 0 {
			return fmt.Errorf("bulk write error: %s", C.GoString(C.libusb_error_name(rc)))
		}
		if transferred <= 0 {
			return fmt.Errorf("bulk write transferred 0 bytes")
		}
		off += int(transferred)
	}
	return nil
}

func (d *USBDevice) bulkRead(maxLen int, timeoutMs int) ([]byte, error) {
	buf := make([]byte, maxLen)
	var transferred C.int
	rc := C.libusb_bulk_transfer(
		d.handle,
		d.epIn,
		(*C.uchar)(unsafe.Pointer(&buf[0])),
		C.int(len(buf)),
		&transferred,
		C.uint(timeoutMs),
	)
	if rc != 0 {
		return nil, fmt.Errorf("bulk read error: %s", C.GoString(C.libusb_error_name(rc)))
	}
	return buf[:int(transferred)], nil
}

func (d *USBDevice) readExact(n int, timeoutMs int) ([]byte, error) {
	out := make([]byte, 0, n)
	for len(out) < n {
		chunk, err := d.bulkRead(n-len(out), timeoutMs)
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
	}
	return out, nil
}

// Command 发送一条 Fastboot 命令并读取完整响应（兼容 INFO / DATA / DATASIZE / OKAY / FAIL）
func (d *USBDevice) Command(cmd string) (okayMsg string, data []byte, infos []string, err error) {
	if err := d.bulkWrite([]byte(cmd), 10000); err != nil {
		return "", nil, nil, err
	}

	for {
		pkt, err := d.bulkRead(512, 30000)
		if err != nil {
			return "", nil, infos, err
		}
		if len(pkt) < 4 {
			return "", nil, infos, fmt.Errorf("short fastboot packet (%d bytes): %x", len(pkt), pkt)
		}
		pktStr := string(pkt)
		tag := pktStr[:4]
		rest := pktStr[4:]

		switch tag {
		case "INFO":
			infos = append(infos, rest)
		case "FAIL":
			return "", data, infos, fmt.Errorf("FAIL: %s", rest)
		case "OKAY":
			return rest, data, infos, nil
		case "DATA":
			// vivo getinfo 直接以 "DATASIZE%08x" 作为单条命令的终止响应包
			if strings.HasPrefix(rest, "SIZE") {
				return pktStr, data, infos, nil
			}
			n, perr := strconv.ParseInt(strings.TrimSpace(rest), 16, 64)
			if perr != nil || n < 0 {
				return "", nil, infos, fmt.Errorf("invalid DATA length %q: %v", rest, perr)
			}
			if n > 0 {
				data, err = d.readExact(int(n), 30000)
				if err != nil {
					return "", nil, infos, err
				}
			}
		default:
			return "", data, infos, fmt.Errorf("unexpected fastboot response %q", string(pkt))
		}
	}
}

// Download 通过 Fastboot download 协议上传二进制数据
func (d *USBDevice) Download(payload []byte) error {
	cmd := fmt.Sprintf("download:%08x", len(payload))
	if err := d.bulkWrite([]byte(cmd), 10000); err != nil {
		return err
	}
	pkt, err := d.bulkRead(512, 10000)
	if err != nil {
		return err
	}
	s := string(pkt)
	if !strings.HasPrefix(s, "DATA") {
		return fmt.Errorf("expected DATA response for download, got %q", s)
	}
	if err := d.bulkWrite(payload, 30000); err != nil {
		return err
	}
	for {
		fin, err := d.bulkRead(512, 30000)
		if err != nil {
			return err
		}
		fs := string(fin)
		if strings.HasPrefix(fs, "INFO") {
			continue
		}
		if strings.HasPrefix(fs, "OKAY") {
			return nil
		}
		return fmt.Errorf("download finish error: %q", fs)
	}
}

// GetInfoUnlock 发送 `getinfo unlock` + `dumpinfo:%08x` 并返回纯 ASCII 挑战串
func (d *USBDevice) GetInfoUnlock() (string, error) {
	resp, _, _, err := d.Command("getinfo unlock")
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(resp, "DATASIZE") {
		return strings.TrimRight(resp, "\x00"), nil
	}
	hexLen := strings.TrimSpace(strings.TrimPrefix(resp, "DATASIZE"))
	n, perr := strconv.ParseInt(hexLen, 16, 64)
	if perr != nil || n <= 0 || n > 4096 {
		return "", fmt.Errorf("invalid DATASIZE response %q", resp)
	}

	// 发送 dumpinfo:%08x: LK 依次返回 "OKAY" -> n 字节原始挑战串 -> "DATASIZE%08x"
	dumpCmd := fmt.Sprintf("dumpinfo:%08x", n)
	if err := d.bulkWrite([]byte(dumpCmd), 10000); err != nil {
		return "", err
	}
	ack, err := d.bulkRead(512, 10000)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(string(ack), "OKAY") {
		return "", fmt.Errorf("dumpinfo unexpected ack: %q", string(ack))
	}
	raw, err := d.readExact(int(n), 10000)
	if err != nil {
		return "", err
	}
	// 读取末尾的 "DATASIZE%08x" 尾包
	_, _ = d.bulkRead(512, 5000)
	return strings.TrimRight(string(raw), "\x00"), nil
}
