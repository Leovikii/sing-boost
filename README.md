# TCP Boost

Measure TCP throughput and review tuning suggestions on x86-64 OpenWrt and Debian. Use the same `tcp-boost-linux-amd64` binary on both devices.

## Local test

Make the binary executable with `chmod +x tcp-boost-linux-amd64`, then run it without arguments. Choose **仅本机** and **下一步**. The test uses the default download target on the system's current network and adjusts only the local device after confirmation.

When BBR or the egress queue needs preparation, review the changes and choose **准备并测速**. The program creates restore points, applies the changes, checks the result, and starts the test. **还原测速环境** restores the pre-test settings.

For scripts, run `./tcp-boost-linux-amd64 test --target https://host/file --json`. The file must be large enough for the requested sample size. If the report asks for preparation, add `--prepare` to confirm it. See `test --help` for options.

On OpenWrt, select **SQM** to enter download and upload rates in kbit/s, for example `90000/45000`. The CLI uses `--sqm 90000/45000`. Existing shaping is preserved.

## Dual test

1. On the controlled device, run the TUI as root and choose **受控端**. It creates its credentials and listens on `[::]:8444`.
2. On the controller, choose **控制端** and connect to the controlled device's reachable HTTPS address on port `8444`.
3. On the first connection, check that the values shown in the two terminals match and choose **两端一致** on both. The controller saves the address and credentials for future tests. Select **下一步** to start.

After pairing, CLI users can run `serve --control --listen ADDRESS:PORT` on the controlled device and `test --mode dual --json` on the controller. Existing `TCP_BOOST_SECRET`, `TCP_BOOST_PIN`, `TCP_BOOST_PEER`, and `TCP_BOOST_LISTEN` settings are also supported.

## Apply and restore

Review the proposed changes and confirm **应用设置**. The program creates restore points before writing settings and repeats the test under the same conditions. Use **还原设置** in the status screen, or run `restore POINT --confirm` on the device that owns the restore point.

The default state directory is `$XDG_STATE_HOME/tcp-boost` or `~/.local/state/tcp-boost`. It holds the identity, reports, status, and restore points. Set an absolute `TCP_BOOST_STATE_DIR` to choose another location. Applied settings use `/etc/sysctl.d/99-tcp-boost-*.conf`.
