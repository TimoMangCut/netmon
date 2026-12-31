# netmon

Daemon giám sát, tự sửa và ưu tiên đường truyền mạng cho VM Ubuntu (iPhone USB Tethering `enx*`, USB Wi-Fi `wlx*`, bridged `ens37`, cách ly Tailscale bằng `nftables`, và `ipv6_guard`).

## Cài đặt

```bash
sudo sh install.sh
```

Sau đó chỉnh sửa `/etc/netmon/config.json` theo môi trường của bạn:
- `locations.home.ssids` & `gw_macs`: tên Wi-Fi / MAC gateway nhà (nếu muốn tự chuyển profile theo vị trí).
- `links.wifi.cards[].mac`: MAC card Wi-Fi USB (có thể để trống nếu nhận diện theo USB VID:PID).
- `isolation.host_off`: tắt hẳn card nội bộ (INT3) từ lúc mở máy, xem mục dưới.
- `tailscale_routes.only`: danh sách IP/CIDR Tailscale được phép đi qua `tailscale0` (ví dụ `["100.x.y.z/32"]`).

## Giao diện & CLI

- Web UI: `http://127.0.0.1:666`
- CLI nhanh: `netmon status`, `netmon check`, `netmon priority iphone,wifi,ens37`, hoặc `python3 show_status.py`.

## INT3: khoá cứng mạng qua Host

> **Mặc định BẬT.** Cài xong, netmon khoá cứng mọi card trong `isolation.internal`. Nếu bạn đang SSH qua card đó thì sẽ mất kết nối. Muốn giữ card, đặt `"host_off": false` trong `/etc/netmon/config.json` **trước khi** khởi động netmon.

- Card bị đóng (`ip link down`), NetworkManager bỏ qua, và nftables chặn hai tầng cả vào lẫn ra (`inet` + `netdev`, gồm ARP, DHCP, Docker).
- `netmon-int3.service` tự khoá lúc mở máy, trước khi có mạng, không cần netmon chạy. Netmon canh thêm và khoá lại nếu bị gỡ, kể cả khi "Tự sửa" đang tắt.
- Chỉ iPhone / USB Wi-Fi được ra mạng. Mất cả hai thì máy mất mạng, INT3 không làm dự phòng.
- Muốn mở lại, hoặc trước khi gỡ netmon: bấm nút **INT3** trên web (hoặc `netmon action toggle_host_off`) để gỡ khoá. Chỉ xoá netmon thì card vẫn bị khoá.
- Tầng `netdev` chiều ra cần kernel 5.16 trở lên. Root trong VM vẫn gỡ khoá được; muốn chắc tuyệt đối thì gỡ card trong cài đặt VM trên máy Host.

## Chuyển Tailscale / NordVPN / mạng bình thường

Kill Switch của NordVPN chặn gói tin của Tailscale nên mỗi lúc chỉ dùng một bên. Chuyển bằng thẻ VPN trên web hoặc CLI (CLI không hỏi xác nhận):

- `netmon action vpn_tailscale`: tắt tự kết nối, ngắt NordVPN, tắt Kill Switch rồi bật Tailscale. Máy ra Internet bằng IP thật. Nếu Tailscale kẹt ở `NoState` (NordVPN tự kết nối lúc mở máy), dịch vụ `tailscaled` được khởi động lại.
- `netmon action vpn_nordvpn`: ngắt Tailscale, kết nối NordVPN rồi bật Kill Switch và tự kết nối.
- `netmon action vpn_off`: tắt cả Tailscale, NordVPN, Kill Switch và tự kết nối NordVPN, dùng mạng bình thường bằng IP thật. Netmon không tự bật lại VPN nào cho đến khi chọn lại, kể cả sau khi khởi động lại máy.

Chuyển không thành công thì netmon cố trả lại trạng thái trước đó. Không có iPhone / USB Wi-Fi thì không chuyển sang Tailscale / NordVPN được, nhưng vẫn tắt được (`vpn_off`). Vừa cắm iPhone / USB Wi-Fi thì netmon chờ mạng lên tối đa 90 giây rồi mới chuyển.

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
