using LocalDPI.App.Engine;
using LocalDPI.Core.Learning;

namespace LocalDPI.App.Ui;

/// <summary>
/// 主界面：只保留 启动/停止、状态，以及一个可折叠语义的“高级”区
/// （QUIC 开关、学习记录查看/清除）。
/// </summary>
public sealed class MainForm : Form
{
    private readonly LearningStore _store;
    private readonly AppConfig _config;
    private readonly DivertService _service;
    private readonly System.Windows.Forms.Timer _uiTimer;

    private readonly Label _title = new();
    private readonly Button _toggleButton = new();
    private readonly Label _statusLabel = new();
    private readonly Label _hintLabel = new();
    private readonly GroupBox _advancedGroup = new();
    private readonly CheckBox _quicCheckBox = new();
    private readonly Label _quicNoteLabel = new();
    private readonly CheckBox _dnsCheckBox = new();
    private readonly ComboBox _dnsPresetCombo = new();
    private readonly TextBox _dnsUpstreamText = new();
    private readonly Label _dnsNoteLabel = new();
    private readonly Button _recordsButton = new();
    private readonly Button _clearButton = new();

    public MainForm(LearningStore store, AppConfig config)
    {
        _store = store;
        _config = config;
        _service = new DivertService(store, config);

        Text = "LocalDPI";
        // 窗口/任务栏显示与 exe 相同的应用图标
        var appIcon = AppIcon.Cached;
        if (appIcon != null)
        {
            Icon = appIcon;
        }

        ClientSize = new Size(470, 462);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Microsoft YaHei UI", 9F);

        _title.Text = "LocalDPI — 本地 DPI 干扰处理";
        _title.Font = new Font(Font.FontFamily, 13F, FontStyle.Bold);
        _title.Location = new Point(18, 14);
        _title.AutoSize = true;

        _toggleButton.Text = "启动";
        _toggleButton.Location = new Point(18, 52);
        _toggleButton.Size = new Size(130, 46);
        _toggleButton.Font = new Font(Font.FontFamily, 12F, FontStyle.Bold);
        _toggleButton.Click += OnToggleClick;

        _statusLabel.Text = "状态：未运行";
        _statusLabel.Location = new Point(164, 56);
        _statusLabel.Size = new Size(290, 40);
        _statusLabel.TextAlign = ContentAlignment.MiddleLeft;

        _hintLabel.Text = "启动后直接用浏览器访问网站即可，无需任何配置。";
        _hintLabel.ForeColor = System.Drawing.Color.Gray;
        _hintLabel.Location = new Point(20, 106);
        _hintLabel.AutoSize = true;

        _advancedGroup.Text = "高级";
        _advancedGroup.Location = new Point(14, 134);
        _advancedGroup.Size = new Size(442, 314);

        _quicCheckBox.Text = "阻断 QUIC（UDP 443，强制浏览器回退 TCP）";
        _quicCheckBox.Checked = _config.BlockQuic;
        _quicCheckBox.Location = new Point(16, 24);
        _quicCheckBox.AutoSize = true;
        _quicCheckBox.CheckedChanged += OnQuicChanged;

        _quicNoteLabel.Text =
            "副作用：HTTP/3 站点回退到 TCP（可能略慢）；个别依赖 QUIC 的应用会受影响。";
        _quicNoteLabel.ForeColor = System.Drawing.Color.Gray;
        _quicNoteLabel.Location = new Point(18, 52);
        _quicNoteLabel.Size = new Size(410, 32);

        _recordsButton.Text = "学习记录…";
        _recordsButton.Location = new Point(16, 94);
        _recordsButton.Size = new Size(120, 30);
        _recordsButton.Click += OnRecordsClick;

        _clearButton.Text = "清除学习记录";
        _clearButton.Location = new Point(146, 94);
        _clearButton.Size = new Size(120, 30);
        _clearButton.Click += OnClearClick;

        var storeLabel = new Label
        {
            Text = "记录重启后自动恢复，7 天过期回退。",
            ForeColor = System.Drawing.Color.Gray,
            Location = new Point(16, 134),
            AutoSize = true,
        };

        // DNS 模块：启用开关 + 预置下拉 + 自定义上游输入
        _dnsCheckBox.Text = "DNS 解析增强（拦截 53，自定义上游，抗污染）";
        _dnsCheckBox.Checked = _config.DnsEnabled;
        _dnsCheckBox.Location = new Point(16, 160);
        _dnsCheckBox.AutoSize = true;
        _dnsCheckBox.CheckedChanged += OnDnsEnabledChanged;

        _dnsPresetCombo.DropDownStyle = ComboBoxStyle.DropDownList;
        _dnsPresetCombo.Location = new Point(16, 186);
        _dnsPresetCombo.Size = new Size(410, 26);
        foreach (var (name, _) in LocalDPI.Core.Dns.DnsUpstream.Presets)
        {
            _dnsPresetCombo.Items.Add(name);
        }

        _dnsPresetCombo.Items.Add("自定义");
        _dnsPresetCombo.SelectedIndexChanged += OnDnsPresetChanged;

        _dnsUpstreamText.Location = new Point(16, 216);
        _dnsUpstreamText.Size = new Size(410, 26);
        _dnsUpstreamText.Text = _config.DnsUpstream;
        _dnsUpstreamText.Leave += OnDnsUpstreamLeave;

        _dnsNoteLabel.Text =
            "DoH（https://…）优先抗污染；上游失败时放行原查询保底。\n" +
            "不修改系统 DNS，关闭即完全恢复；仅处理 A/AAAA，其他类型透传。";
        _dnsNoteLabel.ForeColor = System.Drawing.Color.Gray;
        _dnsNoteLabel.Location = new Point(18, 246);
        _dnsNoteLabel.Size = new Size(412, 46);

        // 预置与当前配置对齐
        int presetIndex = -1;
        for (int i = 0; i < LocalDPI.Core.Dns.DnsUpstream.Presets.Length; i++)
        {
            if (string.Equals(LocalDPI.Core.Dns.DnsUpstream.Presets[i].Value, _config.DnsUpstream,
                    StringComparison.OrdinalIgnoreCase))
            {
                presetIndex = i;
                break;
            }
        }

        _dnsPresetCombo.SelectedIndex = presetIndex >= 0 ? presetIndex : _dnsPresetCombo.Items.Count - 1;

        _advancedGroup.Controls.AddRange(new Control[]
        {
            _quicCheckBox, _quicNoteLabel, _recordsButton, _clearButton, storeLabel,
            _dnsCheckBox, _dnsPresetCombo, _dnsUpstreamText, _dnsNoteLabel,
        });

        Controls.AddRange(new Control[]
        {
            _title, _toggleButton, _statusLabel, _hintLabel, _advancedGroup,
        });

        _uiTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _uiTimer.Tick += (_, _) => UpdateStatus();
        _uiTimer.Start();

        FormClosing += (_, e) =>
        {
            _uiTimer.Stop();

            // 退出流程：先停止捕获、关闭全部句柄，再做驱动服务清理，全部完成才真正退出
            _statusLabel.Text = "正在停止捕获并清理驱动…";
            try
            {
                Cursor = Cursors.WaitCursor;
                Refresh();
            }
            catch
            {
                // 界面已不可用时忽略
            }

            string? stopError = null;
            try
            {
                _service.Stop();
            }
            catch (Exception ex)
            {
                stopError = ex.Message;
                Log.Error("退出停止捕获失败: " + ex.Message);
            }

            WinDivertDriverCleanup.Result cleanup;
            try
            {
                cleanup = WinDivertDriverCleanup.RunOnExit();
            }
            catch (Exception ex)
            {
                cleanup = new WinDivertDriverCleanup.Result(false, false, ex.Message);
                Log.Error("退出驱动清理异常: " + ex.Message);
            }

            try
            {
                Cursor = Cursors.Default;
            }
            catch
            {
                // ignore
            }

            // 清理失败：用户主动关闭时明确提示原因（系统关机等场景仅记日志，避免阻塞关机）
            if ((stopError != null || !cleanup.Succeeded) &&
                e.CloseReason == CloseReason.UserClosing)
            {
                var text = new System.Text.StringBuilder("退出清理未完全成功：\n");
                if (stopError != null)
                {
                    text.AppendLine("· 停止捕获失败：" + stopError);
                }

                if (!cleanup.Succeeded)
                {
                    text.AppendLine("· " + cleanup.Message);
                }

                text.AppendLine();
                text.Append(
                    "WinDivert64.sys 可能仍被占用。可重新打开本程序重试退出清理，\n" +
                    "或以管理员身份运行：sc stop WinDivert");
                MessageBox.Show(
                    this, text.ToString(), "LocalDPI",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            else if (cleanup.OthersDetected)
            {
                Log.Info("退出：其他程序仍在使用 WinDivert，已按策略仅关闭自身句柄");
            }
        };
    }

    private void OnToggleClick(object? sender, EventArgs e)
    {
        if (_service.IsRunning)
        {
            try
            {
                _service.Stop();
                UpdateStatus();
            }
            catch (Exception ex)
            {
                ShowError("停止失败", ex);
            }

            return;
        }

        try
        {
            _service.Start();
            Log.Info("界面：已启动");
        }
        catch (Exception ex)
        {
            _service.LastError = ex.Message;
            Log.Error("启动失败: " + ex.Message);
            MessageBox.Show(
                this,
                "启动失败：\n" + ex.Message +
                "\n\n请确认：\n1) WinDivert.dll 与程序在同一目录；\n2) 以管理员身份运行；\n3) 杀毒软件未拦截驱动。",
                "LocalDPI",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }

        UpdateStatus();
    }

    private void OnQuicChanged(object? sender, EventArgs e)
    {
        try
        {
            _service.SetQuicBlock(_quicCheckBox.Checked);
        }
        catch (Exception ex)
        {
            Log.Error("切换 QUIC 阻断失败: " + ex.Message);
        }
    }

    private void OnDnsEnabledChanged(object? sender, EventArgs e)
    {
        try
        {
            _service.SetDnsEnabled(_dnsCheckBox.Checked);
        }
        catch (Exception ex)
        {
            Log.Error("切换 DNS 模块失败: " + ex.Message);
        }
    }

    private void OnDnsPresetChanged(object? sender, EventArgs e)
    {
        int index = _dnsPresetCombo.SelectedIndex;
        if (index < 0 || index >= LocalDPI.Core.Dns.DnsUpstream.Presets.Length)
        {
            return; // “自定义”不覆盖手输内容
        }

        string value = LocalDPI.Core.Dns.DnsUpstream.Presets[index].Value;
        _dnsUpstreamText.Text = value;
        ApplyDnsUpstream(value);
    }

    private void OnDnsUpstreamLeave(object? sender, EventArgs e)
    {
        string value = _dnsUpstreamText.Text.Trim();
        if (string.IsNullOrEmpty(value) || value == _config.DnsUpstream)
        {
            return;
        }

        if (!ApplyDnsUpstream(value))
        {
            MessageBox.Show(
                this,
                "上游地址无效：\n需为 https://…/dns-query（DoH）或 IP（如 8.8.8.8，可带端口）。",
                "LocalDPI",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            _dnsUpstreamText.Text = _config.DnsUpstream;
        }

        // 与预置重新对齐
        int presetIndex = -1;
        for (int i = 0; i < LocalDPI.Core.Dns.DnsUpstream.Presets.Length; i++)
        {
            if (string.Equals(LocalDPI.Core.Dns.DnsUpstream.Presets[i].Value, _config.DnsUpstream,
                    StringComparison.OrdinalIgnoreCase))
            {
                presetIndex = i;
                break;
            }
        }

        _dnsPresetCombo.SelectedIndexChanged -= OnDnsPresetChanged;
        _dnsPresetCombo.SelectedIndex = presetIndex >= 0 ? presetIndex : _dnsPresetCombo.Items.Count - 1;
        _dnsPresetCombo.SelectedIndexChanged += OnDnsPresetChanged;
    }

    private bool ApplyDnsUpstream(string value)
    {
        try
        {
            return _service.SetDnsUpstream(value);
        }
        catch (Exception ex)
        {
            Log.Error("设置 DNS 上游失败: " + ex.Message);
            return false;
        }
    }

    private void OnRecordsClick(object? sender, EventArgs e)
    {
        using var form = new LearningForm(_store);
        form.ShowDialog(this);
    }

    private void OnClearClick(object? sender, EventArgs e)
    {
        var confirm = MessageBox.Show(
            this,
            "确定清除全部学习记录？下次访问各网站将从直连档位重新尝试。",
            "LocalDPI",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);
        if (confirm == DialogResult.Yes)
        {
            _store.Clear();
            Log.Info("界面：学习记录已清除");
        }
    }

    private void UpdateStatus()
    {
        if (_service.IsRunning)
        {
            var s = _service.GetStats();
            string quic = _service.QuicBlockEnabled ? "QUIC已阻断" : "QUIC放行";
            string dns = _service.DnsEnabled ? "DNS增强" : "DNS关闭";
            _statusLabel.Text =
                $"状态：运行中 · 包 {s.Packets}（入 {s.Inbound} · 出 {s.Outbound}）\n" +
                $"成功 {s.Succeeded} · 失败 {s.Failed} · 切换 {s.Switches} · SYN超时 {s.SynTimeouts} · {quic} · {dns}";
            _toggleButton.Text = "停止";

            // 网络级失败提示：SYN 超时不是策略可控的问题，如实呈现避免误解
            _hintLabel.Text = s.SynTimeouts >= 50
                ? $"提示：SYN 超时已 {s.SynTimeouts} 次——多为网络级丢弃/IP 封锁（非策略可控），" +
                  "可对照日志 flow= 字段查看目标地址。"
                : "启动后直接用浏览器访问网站即可，无需任何配置。";
        }
        else
        {
            _statusLabel.Text = _service.LastError != null
                ? "状态：未运行（上次启动失败）"
                : "状态：未运行";
            _toggleButton.Text = "启动";
            _hintLabel.Text = "启动后直接用浏览器访问网站即可，无需任何配置。";
        }
    }

    private static void ShowError(string title, Exception ex)
    {
        MessageBox.Show(title + "：\n" + ex.Message, "LocalDPI", MessageBoxButtons.OK, MessageBoxIcon.Error);
    }
}
