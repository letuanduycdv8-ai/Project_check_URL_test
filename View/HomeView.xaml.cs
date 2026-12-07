using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.Remoting.Activation;
using System.Threading;                         // [НОВОЕ] для CancellationTokenSource
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Net.NetworkInformation;
using System.ComponentModel;
using System.Runtime.CompilerServices;
namespace Project_check_URL.View
{
    public class DetailRequestedEventArgs : EventArgs
    {
        public string Url { get; set; }
        public List<CheckItem> Items { get; set; }
    }
    // Одна строка "метка: значение" в разделе деталей пункта проверки.
    // Value == null — строка является заголовком группы (например "Flagged as malicious (3)").
    public class DetailLine
    {
        public DetailLine(string label, string value)
        {
            Label = label;
            Value = value;
        }

        public string Label { get; }
        public string Value { get; }
        public bool IsHeading { get { return Value == null; } }
    }

    public class CheckItem : INotifyPropertyChanged
    {
        private string _finding, _level, _assessment;
        private List<DetailLine> _details = new List<DetailLine>();

        public string Criterion { get; set; }

        public string Finding
        {
            get { return _finding; }
            set { _finding = value; OnPropertyChanged(); }
        }

        public string Level
        {
            get { return _level; }
            set { _level = value; OnPropertyChanged(); }
        }

        // Собственная оценка этого пункта (если есть), отображается в блоке ASSESSMENT экрана Detail.
        // Если пусто, Detail использует общую рекомендацию по Level.
        public string Assessment
        {
            get { return _assessment; }
            set { _assessment = value; OnPropertyChanged(); }
        }

        // Подробное содержимое (что удалось загрузить и проверить) для экрана Detail.
        // При новом результате список присваивается целиком, чтобы DetailView обновился автоматически.
        public List<DetailLine> Details
        {
            get { return _details; }
            set { _details = value ?? new List<DetailLine>(); OnPropertyChanged(); }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged([CallerMemberName] string name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }


    public partial class HomeView : UserControl
    {
        private API_request _api;     // создаётся лениво, при первой проверке
        private int _checkId;         // нумерация каждой проверки, чтобы отбрасывать устаревшие результаты

        private API_request GetApi()
        {
            if (_api == null)
            {
                string key = "326f31e0c1cd810509de12b95c48924202583fc52178dd26ce7e475d442fda9c";
                _api = new API_request(key);
            }
            return _api;
        }
        public event EventHandler<DetailRequestedEventArgs> DetailRequested;

        private string _lastUrl;
        private List<CheckItem> _lastItems;

        private bool _checking;   // идёт ожидание проверки сети

        private CancellationTokenSource _netCts;   // [НОВОЕ] для защиты от дребезга (debounce)
        private CancellationTokenSource _scanCts;

        // True when the switch is ON (online checks allowed)
        private bool OnlineMode => OnlineToggle.IsChecked == true;

        public HomeView()
        {
            InitializeComponent();

            string path = System.IO.Path.Combine(
                AppDomain.CurrentDomain.BaseDirectory, "Data", "confusables.txt");
            Offline_check.LoadConfusables(path);

            Loaded += (s, e) =>
            {
                NetworkChange.NetworkAvailabilityChanged += OnNetworkChanged;
                NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
            };
            Unloaded += (s, e) =>
            {
                NetworkChange.NetworkAvailabilityChanged -= OnNetworkChanged;
                NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
                _netCts?.Cancel();
            };

            _ = RefreshNetworkAsync();
        }

        private void SetChecking(bool busy)
        {
            _checking = busy;
            CheckingSpinner.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
            OnlineToggle.IsEnabled = !busy;
            if (busy)
            {
                OnlineToggle.Content = "Checking...";
                StatusText.Text = "Checking connection...";
            }
        }

        //
        private async Task RefreshNetworkAsync()
        {
            if (_checking) return;
            SetChecking(true);

            bool online = false;
            try
            {
                online = await Check_Internet.IsOnlineAsync();
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine("Error: " + ex);
            }
            finally
            {
                SetChecking(false);
            }

            OnlineToggle.IsChecked = online;
            ApplyNetworkState();
            StatusText.Text = "Ready";
        }


        private void OnNetworkChanged(object sender, NetworkAvailabilityEventArgs e)
            => _ = DebouncedRefreshAsync();

        private void OnNetworkAddressChanged(object sender, EventArgs e)
            => _ = DebouncedRefreshAsync();
        private async Task DebouncedRefreshAsync()
        {
            _netCts?.Cancel();
            _netCts = new CancellationTokenSource();
            var token = _netCts.Token;

            try
            {
                await Task.Delay(1500, token);
                await Dispatcher.InvokeAsync(() => RefreshNetworkAsync()).Task.Unwrap();
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine("Network refresh: " + ex.Message);
            }
        }

        private void ApplyNetworkState()
        {
            bool on = OnlineMode;
            OnlineToggle.Content = on ? "Online" : "Offline";
            OnlineCard.Opacity = on ? 1.0 : 0.45;

        }
        private void OnlineToggle_Changed(object sender, RoutedEventArgs e)
        {
            if (OnlineCard == null
                || OnlineToggle == null || _checking) return;

            ApplyNetworkState();
        }

        private async void CheckButton_Click(object sender, RoutedEventArgs e)
        {
            System.Diagnostics.Debug.WriteLine(
                        $"[CHECK] CheckButton_Click called | URL = {LinkTextBox.Text}");
            if (_checking)
            {
                StatusText.Text = "Checking connection, please wait...";
                return;
            }

            string input = LinkTextBox.Text.Trim();
            if (!Uri.TryCreate(input, UriKind.Absolute, out Uri uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                MessageBox.Show("Please enter a valid URL, example: https://example.com");
                return;
            }

            int myId = ++_checkId;

            // Отменяем предыдущее сканирование, если оно ещё выполняется
            _scanCts?.Cancel();
            _scanCts = null;

            // Offline check
            List<CheckFinding> homograph = Offline_check.CheckHomograph(uri);
            string domainLevel = homograph.Any(f => f.Level == "Danger") ? "Danger" :
                                 homograph.Any(f => f.Level == "Warning") ? "Warning" :
                                 "Safe";

            var items = new List<CheckItem>
    {
        new CheckItem { Criterion = "Protocol",
            Finding = uri.Scheme == "https" ? "HTTPS (encrypted)" : "HTTP (not encrypted)",
            Level = uri.Scheme == "https" ? "Safe" : "Warning",
            Details = CheckDetails.ForProtocol(uri) },
        new CheckItem { Criterion = "Domain",
            Finding = uri.Host, Level = domainLevel,
            Details = CheckDetails.ForDomain(uri) },
    };

            foreach (CheckFinding f in homograph)
            {
                items.Add(new CheckItem
                {
                    Criterion = f.Criterion,
                    Finding = f.Finding,
                    Level = f.Level,
                    Details = CheckDetails.ForHomograph(uri, f)
                });
            }

            // OnlineCheck
            // 1. Prepare offline results only
            string localReason = ClientMng.NonPublicTargetReason(uri);
            bool runOnline = OnlineMode && localReason == null;

            CheckItem redirects = null;
            CheckItem reputation = null;
            CheckItem contentType = null;
            CheckItem blacklist = null;

            // 2. Display Offline Check results first
            _lastUrl = input;
            _lastItems = items;
            ShowResult(items, input);

            // 3. Stop immediately if Offline Check detects Danger
            bool offlineDanger = items.Any(i => i.Level == "Danger");

            if (offlineDanger)
            {
                StatusText.Text =
                    "Blocked: Offline Check detected a dangerous URL.";

                return;
            }

            // 4. Continue only if Offline Check allows it
            StatusText.Text = "Checked: " + uri.Host +
                   (!OnlineMode ? " (offline)"
                  : localReason != null
                      ? " (offline only: " + localReason + ", not sent to online services)"
                      : " - scanning online...");

            if (!runOnline)
                return;

            // 5. Create Online Check placeholders only after passing Offline Check
            redirects = new CheckItem
            {
                Criterion = "Redirects",
                Finding = "Scanning...",
                Level = "Warning",
                Details = CheckDetails.Pending(
                    "Waiting for the server to answer...")
            };

            reputation = new CheckItem
            {
                Criterion = "Reputation",
                Finding = "Scanning...",
                Level = "Warning",
                Details = CheckDetails.Pending(
                    "Waiting for VirusTotal to finish the scan...")
            };

            contentType = new CheckItem
            {
                Criterion = "Content-Type",
                Finding = "Scanning...",
                Level = "Warning",
                Details = CheckDetails.Pending(
                    "Waiting for the server to answer...")
            };

            blacklist = new CheckItem
            {
                Criterion = "Blacklist",
                Finding = "Scanning...",
                Level = "Warning",
                Details = CheckDetails.Pending(
                    "Waiting for VirusTotal to finish the scan...")
            };

            // Create a new list instead of modifying the list
            // currently assigned to ResultGrid.ItemsSource.
            var onlineItems = new List<CheckItem>(items);

            onlineItems.Add(redirects);
            onlineItems.Add(reputation);
            onlineItems.Add(contentType);
            onlineItems.Add(blacklist);

            // Save the complete results.
            _lastItems = onlineItems;

            // Display the new list.
            ShowResult(onlineItems, input);



            // Отменяем предыдущее сканирование, если оно ещё выполняется
            _scanCts?.Cancel();

            // Создаём отдельный токен для текущего сканирования
            var scanCts = new CancellationTokenSource();
            _scanCts = scanCts;

            bool[] ok;
            try
            {
                System.Diagnostics.Debug.WriteLine(
                            $"[CHECK] Starting online checks | ID = {myId}");
                // VirusTotal (медленно, может занимать более минуты) и HTTP-проверка выполняются параллельно:
                // что завершилось раньше — заполняется раньше, ошибка одного не уничтожает результат другого
                ok = await Task.WhenAll(
                    FillVirusTotalAsync(input, myId, reputation, blacklist),
                    FillHttpAsync(input, myId, scanCts.Token, redirects, contentType, items));
            }
            finally
            {
                if (ReferenceEquals(_scanCts, scanCts))
                    _scanCts = null;

                scanCts.Dispose();
            }

            if (myId != _checkId) return;   // пользователь нажал Clear или проверил другую ссылку

            StatusText.Text = ok.All(x => x)
                ? "Checked: " + uri.Host
                : "Checked: " + uri.Host + " (some online checks failed)";
            UpdateVerdict(onlineItems);
        }

        // Сканирует VirusTotal и заполняет строки Reputation и Blacklist. Возвращает false при ошибке.
        //  - HomeView получает общий вывод: Finding + Level (из VtVerdict).
        //  - DetailView получает Assessment и Details (из VtReport / VtVerdict).
        private async Task<bool> FillVirusTotalAsync(string url, int myId, CheckItem reputation, CheckItem blacklist)
        {
            try
            {
                ScanResult r = await GetApi().ScanUrlAsync(url);

                if (myId != _checkId) return true;   // устаревший результат, отбрасываем

                // Данные сообщества берём из уже полученного GET /urls/{id}.
                // Дополнительные запросы к VirusTotal здесь не выполняются.
                VtUrlInfo urlInfo = null;
                try
                {
                    if (!string.IsNullOrWhiteSpace(r.UrlObjectJson))
                        urlInfo = VtUrlInfo.Parse(r.UrlObjectJson);
                }
                catch (Exception urlInfoEx)
                {
                    System.Diagnostics.Debug.WriteLine("VT URL object parse error: " + urlInfoEx.Message);
                    urlInfo = null;
                }

                // Исходный JSON анализа уже сохранён API_request в RAM.
                VtReport report = null;
                VtVerdict verdict = null;
                try
                {
                    string rawJson = VT_ScanStore.Load(r.AnalysisId);
                    if (!string.IsNullOrWhiteSpace(rawJson))
                    {
                        report = VtReport.Parse(r.AnalysisId, rawJson);
                        verdict = VtVerdictBuilder.Build(report);
                    }
                }
                catch (Exception parseEx)
                {
                    System.Diagnostics.Debug.WriteLine("VT_response error: " + parseEx.Message);
                    report = null;
                    verdict = null;
                }

                if (verdict != null)
                {
                    // Blacklist: общий вывод берётся из verdict, чтобы Home и Detail всегда совпадали
                    blacklist.Finding = verdict.Finding;
                    blacklist.Level = CardLevel(verdict.Level);
                    blacklist.Assessment = verdict.Assessment;
                    blacklist.Details = CheckDetails.ForBlacklist(report, verdict);

                    ReputationEval reputationEval = ReputationEval.Evaluate(report, verdict, urlInfo);
                    reputation.Finding = reputationEval.Finding;
                    reputation.Level = reputationEval.Level;
                    reputation.Assessment = reputationEval.Assessment;
                    reputation.Details = reputationEval.Details;
                }
                else
                {
                    // Нет исходного JSON или он не читается: используем сводные данные из API_request
                    int total = r.Malicious + r.Suspicious + r.Harmless + r.Undetected;

                    blacklist.Finding = r.Malicious + " malicious, " + r.Suspicious + " suspicious (of " + total + " engines)";
                    blacklist.Level = r.Malicious > 0 ? "Danger" : r.Suspicious > 0 ? "Warning" : "Safe";
                    blacklist.Details = CheckDetails.ForBlacklist(r);

                    ReputationEval reputationEval = ReputationEval.Evaluate(r, urlInfo);
                    reputation.Finding = reputationEval.Finding;
                    reputation.Level = reputationEval.Level;
                    reputation.Assessment = reputationEval.Assessment;
                    reputation.Details = reputationEval.Details;
                }

                return true;
            }
            catch (Exception ex)
            {
                if (myId != _checkId) return false;

                blacklist.Finding = "Unavailable: " + ex.Message;
                blacklist.Details = CheckDetails.ForError("VirusTotal", ex);
                reputation.Finding = "Unavailable";
                reputation.Details = CheckDetails.ForError("VirusTotal", ex);
                return false;
            }
        }

        // В интерфейсе только 3 уровня Safe / Warning / Danger; "Unknown" вердикта показывается как Warning
        private static string CardLevel(string level)
        {
            return (level == "Safe" || level == "Danger") ? level : "Warning";
        }

        // HTTP-проверка (без загрузки тела) и заполнение строк Redirects и Content-Type. Возвращает false при ошибке.
        private async Task<bool> FillHttpAsync(string url, int myId, CancellationToken token,
                                               CheckItem redirects, CheckItem contentType,
                                               List<CheckItem> offlineItems)
        {
            try
            {
                System.Diagnostics.Debug.WriteLine(
                     $"[HTTP] Calling ClientMng.RunAsync | URL = {url}");

                HttpProbeResult p = await ClientMng.RunAsync(url, token);

                System.Diagnostics.Debug.WriteLine(
                    $"[HTTP] RunAsync completed | URL = {url} | Result = {p}");

                if (myId != _checkId) return true;   // устаревший результат, отбрасываем

                // Офлайн-находки по адресам редиректа вливаются в строки Offline (худший уровень по цепочке)
                CheckDetails.MergeRedirectHops(offlineItems, p);

                // Redirects: явно показываем, был ли редирект и куда он привёл
                redirects.Finding = CheckDetails.RedirectsFinding(p);
                redirects.Level = CheckDetails.RedirectsLevel(p);
                redirects.Details = CheckDetails.ForRedirects(p);

                // Цепочка остановлена на шаге редиректа: показываем Danger и обновляем вывод СРАЗУ,
                // не дожидаясь VirusTotal.
                if (redirects.Level == "Danger")
                {
                    StatusText.Text = p.BlockKind == "non-public"
                        ? "Blocked: this link redirects to a local/private address (" + p.BlockDetail + ")."
                        : "Blocked: this link redirects to a dangerous address (" + p.BlockDetail + ").";
                    if (_lastItems != null) UpdateVerdict(_lastItems);
                }

                // Content-Type (заменяет прежнюю строку SSL)
                if (p.ContentType == null)
                {
                    contentType.Finding = p.Error != null ? "Unavailable: " + p.Error : "Not provided";
                    contentType.Level = "Warning";
                }
                else
                {
                    contentType.Finding = p.ContentType;
                    contentType.Level = CheckDetails.ContentTypeLevel(p);
                }
                contentType.Details = CheckDetails.ForContentType(p);

                return p.Error == null;
            }
            catch (Exception ex)
            {
                if (myId != _checkId) return false;

                redirects.Finding = "Unavailable: " + ex.Message;
                redirects.Details = CheckDetails.ForError("HTTP check", ex);
                contentType.Finding = "Unavailable";
                contentType.Details = CheckDetails.ForError("HTTP check", ex);
                return false;
            }
        }

        // Собирает отображение и вердикт для повторного вызова после получения онлайн-результатов
        private void ShowResult(List<CheckItem> items, string input)
        {
            // Detach the old source before assigning the new one.
            ResultGrid.ItemsSource = null;
            ResultGrid.ItemsSource = items;

            CheckedUrlText.Text = input;
            UpdateVerdict(items);

            HeroText.Visibility = Visibility.Collapsed;
            EmptyHint.Visibility = Visibility.Collapsed;
            PipelineOverview.Visibility = Visibility.Collapsed;
            ResultPanel.Visibility = Visibility.Visible;

            PageScroll.ScrollToTop();
        }

        // DataGrid перехватывает событие прокрутки колесом; передаём его ScrollViewer всей страницы
        private void ResultGrid_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
        {
            PageScroll.ScrollToVerticalOffset(PageScroll.VerticalOffset - e.Delta * 0.8);
            e.Handled = true;
        }

        // Каждый шаг содержит свои критерии (Criterion)
        private static readonly string[][] StepCriteria =
{
    new[] { "Protocol", "Domain", "Punycode (IDN)", "Mixed writing systems", "Brand impersonation", "IP address" }, // Offline
    new[] { "Redirects", "Content-Type" },                                                               // Online (HTTP)
    new[] { "Reputation", "Blacklist" }                                                                  // VirusTotal
};

        private static Brush Hex(string hex)
        {
            return (Brush)new BrushConverter().ConvertFromString(hex);
        }

        private void UpdateVerdict(List<CheckItem> items)
        {
            TextBlock[] labels = { StepOfflineText, StepOnlineText, StepVtText };
            bool anyDanger = items.Any(i => i.Level == "Danger");
            int warnSteps = 0;
            bool pending = false;

            for (int s = 0; s < StepCriteria.Length; s++)
            {
                List<CheckItem> step = items.Where(i => StepCriteria[s].Contains(i.Criterion)).ToList();

                if (step.Count == 0)                                  // офлайн-режим: шаг не выполняется
                {
                    labels[s].Text = "Not run";
                    labels[s].Foreground = Hex("#668BA4");
                    continue;
                }

                if (step.Any(i => i.Finding == "Scanning..."))
                {
                    pending = true;
                    labels[s].Text = "Scanning...";
                    labels[s].Foreground = Hex("#82A8C0");
                    continue;
                }

                int warn = step.Count(i => i.Level == "Warning");
                bool stepWarn = warn * 2 >= step.Count;               // warning >= 50% критериев
                if (stepWarn) warnSteps++;

                string status = step.Any(i => i.Level == "Danger") ? "Danger"
                              : stepWarn ? "Warning" : "Safe";

                labels[s].Text = status + "  (" + warn + "/" + step.Count + " warning)";
                labels[s].Foreground = status == "Danger" ? Hex("#FF6B7A")
                                     : status == "Warning" ? Hex("#F2C14E")
                                     : Hex("#5FD99B");
            }

            if (anyDanger || warnSteps >= 2)
            {
                VerdictText.Text = "DANGEROUS";
                VerdictText.Foreground = Hex("#FF6B7A");
            }
            else if (pending)
            {
                VerdictText.Text = "CHECKING...";
                VerdictText.Foreground = Hex("#82A8C0");
            }
            else if (warnSteps == 1)
            {
                VerdictText.Text = "WARNING";
                VerdictText.Foreground = Hex("#F2C14E");
            }
            else
            {
                VerdictText.Text = "SAFE";
                VerdictText.Foreground = Hex("#5FD99B");
            }
        }
        private void ClearButton_Click(object sender, RoutedEventArgs e)
        {
            LinkTextBox.Clear();
            ResultGrid.ItemsSource = null;
            ResultPanel.Visibility = Visibility.Collapsed;
            PipelineOverview.Visibility = Visibility.Visible;
            HeroText.Visibility = Visibility.Visible;
            EmptyHint.Visibility = Visibility.Visible;
            PageScroll.ScrollToTop();
            StatusText.Text = "Ready";
            _checkId++;
            _lastItems = null;
            _lastUrl = null;
            _scanCts?.Cancel();
            _scanCts = null;
        }
        private void Show_result(object sender, RoutedEventArgs e)
        {

            if (_lastItems == null) return;

            DetailRequested?.Invoke(this, new DetailRequestedEventArgs
            {
                Url = _lastUrl,
                Items = _lastItems
            });

        }
        // Экспорт всех результатов (все карточки в открытом состоянии) в HTML-файл
        private void Export_Click(object sender, RoutedEventArgs e)
        {
            ExportCommand.Run(_lastUrl, _lastItems, msg => StatusText.Text = msg);
        }

        private void Show_information(object sender, RoutedEventArgs e)
        {
            string instructionText = "Инструкция по использованию программы\r\n\r\n1. Введите URL-адрес сайта в поле ввода.\r\n2. Нажмите кнопку «Проверить», чтобы начать анализ.\r\n3. Дождитесь завершения проверки. Программа выполняет:\r\n   - Offline Check — проверку структуры URL, домена и потенциальных признаков подмены.\r\n   - VirusTotal — анализ репутации URL с использованием внешней базы угроз.\r\n   - Online Check — проверку доступности сайта, HTTP-статуса, перенаправлений и характеристик ответа сервера.\r\n4. Просмотрите общий результат проверки и уровень риска.\r\n5. Откройте раздел «Details», чтобы ознакомиться с подробной информацией по каждому этапу анализа.\r\n\r\nВажно: Результат проверки носит информационный характер и не гарантирует абсолютную безопасность сайта. Для работы онлайн-проверки требуется подключение к Интернету.\r\n";
            MessageBox.Show(
                instructionText,
                "Инструкция по использованию",
                MessageBoxButton.OK,
                MessageBoxImage.Information
                );
        }
        private void Sign_out(object sender, RoutedEventArgs e)
        {

        }
        private void Tool_Enter(object sender, MouseEventArgs e)
        {
            var item = sender as FrameworkElement;
            StatusText.Text = item.Tag.ToString();
        }
        private void Leave(object sender, MouseEventArgs e)
        {
            StatusText.Text = "ready";
        }
    }
}