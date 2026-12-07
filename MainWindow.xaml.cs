using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using Project_check_URL.View;

namespace Project_check_URL
{
    public partial class MainWindow : Window
    {
        private bool _isSwitching;
        private HomeView _home;

        public MainWindow()
        {
            InitializeComponent();
            MainContent.RenderTransform = new TranslateTransform();

            // MenuItem.Click is a bubbling routed event. This lets the window
            // handle the existing About and Sign out items without changing XAML.
            AddHandler(MenuItem.ClickEvent, new RoutedEventHandler(MenuItem_Click), true);

            ShowLogin();
        }

        private LoginView CreateLoginView()
        {
            var login = new LoginView();
            login.LoginSucceeded += (s, e) => ShowHome();
            return login;
        }

        private void ShowLogin()
        {
            MainContent.Content = CreateLoginView();
        }

        private void ShowHome()
        {
            if (_home == null)
            {
                _home = new HomeView();
                _home.DetailRequested += (s, e) => ShowDetail(e);
            }

            SwitchTo(_home);
        }

        private void ShowDetail(DetailRequestedEventArgs args)
        {
            var detail = new DetailView(args.Url, args.Items);
            detail.BackRequested += (s, e) => ShowHome();
            SwitchTo(detail);
        }

        private void MenuItem_Click(object sender, RoutedEventArgs e)
        {
            var item = e.OriginalSource as MenuItem ?? e.Source as MenuItem;
            if (item == null)
                return;

            string header = Convert.ToString(item.Header);
            if (string.IsNullOrWhiteSpace(header))
                return;

            // WPF access keys use "_" in the Header text.
            string command = header.Replace("_", "").Trim();

            if (string.Equals(command, "About", StringComparison.OrdinalIgnoreCase))
            {
                ShowAbout();
                e.Handled = true;
            }
            else if (string.Equals(command, "Sign out", StringComparison.OrdinalIgnoreCase))
            {
                SignOut();
                e.Handled = true;
            }
        }

        private void ShowAbout()
        {
            const string aboutText =
               "Это первое приложение, разработанное мной. В настоящее время оно всё ещё находится в стадии разработки, поэтому некоторые ограничения и недостатки пока могут сохраняться.\n\n" +

                "Текущие возможности:\n" +
                "На данный момент приложение проверяет сам URL-адрес, а также информацию, полученную от сервера, например HTTP-заголовки ответа, Content-Type и перенаправления (редиректы). " +
                "Приложение пока не выполняет углублённый анализ всего содержимого веб-страницы. " +
                "Более глубокий анализ содержимого страниц планируется реализовать в будущих версиях.\n\n" +

                "Ограничения VirusTotal API:\n" +
                "В настоящее время приложение использует бесплатный API-ключ VirusTotal. Бесплатный тариф ограничивает количество проверок примерно 4 различными URL-адресами в минуту. " +
                "Поэтому при достижении этого лимита запросы могут задерживаться или отклоняться.\n" +
                "Доступ к VirusTotal также может быть ограничен на территории России. В зависимости от используемого сетевого подключения для доступа приложения к API может потребоваться VPN.";

            MessageBox.Show(
                aboutText,
                "About Project Check URL",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }

        private void SignOut()
        {
            // Stop and clear all data belonging to the current in-memory session.
            if (_home != null)
            {
                _home.ClearSessionData();
                _home = null;
            }

            VT_ScanStore.Clear();

            // Create a fresh login view and return to it using the normal transition.
            SwitchTo(CreateLoginView());
        }

        private void SwitchTo(UIElement newView)
        {
            if (_isSwitching) return;

            _isSwitching = true;
            MainContent.IsHitTestVisible = false;

            var fadeOut = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(350))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn }
            };

            fadeOut.Completed += (s, e) =>
            {
                MainContent.Content = newView;

                var fadeIn = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(500))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                };
                var slide = new DoubleAnimation(24, 0, TimeSpan.FromMilliseconds(500))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                };

                fadeIn.Completed += (s2, e2) =>
                {
                    MainContent.BeginAnimation(OpacityProperty, null);
                    MainContent.Opacity = 1;
                    MainContent.IsHitTestVisible = true;
                    _isSwitching = false;
                };

                MainContent.BeginAnimation(OpacityProperty, fadeIn);
                ((TranslateTransform)MainContent.RenderTransform)
                    .BeginAnimation(TranslateTransform.YProperty, slide);
            };

            MainContent.BeginAnimation(OpacityProperty, fadeOut);
        }
    }
}
