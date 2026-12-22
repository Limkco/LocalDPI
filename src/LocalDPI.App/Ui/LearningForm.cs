using LocalDPI.Core.Learning;

namespace LocalDPI.App.Ui;

/// <summary>学习记录查看窗口（主机名 / 策略 / 时间 三项）。</summary>
public sealed class LearningForm : Form
{
    private readonly LearningStore _store;
    private readonly ListView _list = new();
    private readonly Label _countLabel = new();

    public LearningForm(LearningStore store)
    {
        _store = store;

        Text = "学习记录";
        var appIcon = AppIcon.Cached;
        if (appIcon != null)
        {
            Icon = appIcon;
        }

        ClientSize = new Size(520, 380);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Microsoft YaHei UI", 9F);

        _list.Location = new Point(12, 12);
        _list.Size = new Size(496, 316);
        _list.View = View.Details;
        _list.FullRowSelect = true;
        _list.GridLines = true;
        _list.Columns.Add("主机名", 240);
        _list.Columns.Add("策略", 130);
        _list.Columns.Add("时间", 110);

        _countLabel.Location = new Point(14, 336);
        _countLabel.AutoSize = true;

        var closeButton = new Button
        {
            Text = "关闭",
            Location = new Point(433, 332),
            Size = new Size(75, 30),
        };
        closeButton.Click += (_, _) => Close();

        Controls.AddRange(new Control[] { _list, _countLabel, closeButton });

        Load += (_, _) => Reload();
    }

    private void Reload()
    {
        _list.BeginUpdate();
        _list.Items.Clear();
        var now = DateTimeOffset.UtcNow;
        foreach (var v in _store.Snapshot())
        {
            var when = DateTimeOffset.FromUnixTimeMilliseconds(v.TimeUtcMs).ToLocalTime();
            var item = new ListViewItem(v.Host);
            item.SubItems.Add(v.Strategy);
            item.SubItems.Add(when.ToString("yyyy-MM-dd HH:mm"));
            _list.Items.Add(item);
        }

        _list.EndUpdate();
        _countLabel.Text = $"共 {_list.Items.Count} 条 · 7 天过期自动回退";
    }
}
