# netmon

Daemon giám sát, tự sửa và ưu tiên đường truyền mạng cho VM Ubuntu (iPhone USB Tethering `enx*`, USB Wi-Fi `wlx*`, bridged `ens37`, cách ly Tailscale bằng `nftables`, và `ipv6_guard`).

## Cài đặt

```bash
sudo sh install.sh
```

Sau đó chỉnh sửa `/etc/netmon/config.json` theo môi trường của bạn:
- `locations.home.ssids` & `gw_macs`: tên Wi-Fi / MAC gateway nhà (nếu muốn tự chuyển profile theo vị trí).
- `links.wifi.cards[].mac`: MAC card Wi-Fi USB (có thể để trống nếu nhận diện theo USB VID:PID).
- `tailscale_routes.only`: danh sách IP/CIDR Tailscale được phép đi qua `tailscale0` (ví dụ `["100.x.y.z/32"]`).

## Giao diện & CLI

- Web UI: `http://127.0.0.1:666`
- CLI nhanh: `netmon status`, `netmon check`, `netmon priority iphone,wifi,ens37`, hoặc `python3 show_status.py`.

## Rule USB Wi-Fi (tùy chọn trong `wifi-usb/`)

Nếu dùng USB Wi-Fi Realtek (`rtl8821au` / `rtw88`) trong VMware:
- `wifi-usb/70-tplink-wifi-nopm.rules` → `/etc/udev/rules.d/`
- `wifi-usb/{8821au,rtw88,regdom-vn}.conf` và `rtw88-manual.conf` → `/etc/modprobe.d/`

### Lưu ý biên dịch driver `morrownr/8821au-20210708` trên kernel 7.0 (Ubuntu 26.04)

Nếu biên dịch `morrownr/8821au-20210708` bị lỗi ở hàm `cfg80211_rtw_remain_on_channel`, sửa 1 dòng trong `os_dep/linux/ioctl_cfg80211.c`:

```diff
-#if (LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0))
+#if (LINUX_VERSION_CODE >= KERNEL_VERSION(7, 1, 0))
```
