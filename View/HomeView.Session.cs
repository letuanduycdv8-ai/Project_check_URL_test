﻿using System;
using System.Windows;
using System.Windows.Controls;

namespace Project_check_URL.View
{
    public partial class HomeView : UserControl
    {
        /// <summary>
        /// Clears in-memory data and stops work associated with the current login session.
        /// The persistent user database is intentionally not touched.
        /// </summary>
        public void ClearSessionData()
        {
            // Invalidate results from any asynchronous check that may still be running.
            _checkId++;

            try
            {
                _scanCts?.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // The scan may have completed at the same time as sign out.
            }
            _scanCts = null;

            try
            {
                _netCts?.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // The debounce operation may have completed at the same time.
            }
            _netCts = null;

            // Drop the API client reference and all result data held by this view.
            _api = null;
            _lastUrl = null;
            _lastItems = null;
            _checking = false;

            // Reset the visible controls so this view contains no previous-session data.
            LinkTextBox.Clear();
            ResultGrid.ItemsSource = null;
            ResultPanel.Visibility = Visibility.Collapsed;
            PipelineOverview.Visibility = Visibility.Visible;
            HeroText.Visibility = Visibility.Visible;
            EmptyHint.Visibility = Visibility.Visible;
            CheckingSpinner.Visibility = Visibility.Collapsed;
            OnlineToggle.IsEnabled = true;
            StatusText.Text = "Ready";
            PageScroll.ScrollToTop();
        }
    }
}
