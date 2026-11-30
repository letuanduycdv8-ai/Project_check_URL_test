using System;
using System.Collections.Generic;
using System.Linq;
using System.Web.Script.Serialization;
using Project_check_URL.View;

namespace Project_check_URL
{
    internal class EngineVerdict
    {
        public string Engine { get; set; }
        public string Category { get; set; }   // malicious / suspicious / harmless / undetected / timeout
        public string Result { get; set; }     // phishing / malware / malicious / clean ...
        public string Method { get; set; }
    }

    // Структурированные данные, извлечённые из сырого JSON GET /analyses/{id}
    internal class VtReport
    {
        public string AnalysisId { get; set; }
        public string Status { get; set; }
        public DateTime? ScanDateUtc { get; set; }
        public string Url { get; set; }
        public string UrlId { get; set; }
        public int Malicious { get; set; }
        public int Suspicious { get; set; }
        public int Harmless { get; set; }
        public int Undetected { get; set; }
        public int Timeout { get; set; }
        public List<EngineVerdict> Engines { get; private set; }

        public VtReport() { Engines = new List<EngineVerdict>(); }

        public bool IsCompleted { get { return Status == "completed"; } }
        // Готовый отчёт VirusTotal (не новое сканирование); AnalysisId получает префикс "existing-" от API_request
        public bool IsExisting { get { return AnalysisId != null && AnalysisId.StartsWith("existing-", StringComparison.Ordinal); } }
        public int Responding { get { return Malicious + Suspicious + Harmless; } }
        public int TotalEngines { get { return Responding + Undetected + Timeout; } }
        public string VtPageUrl
        {
            get { return string.IsNullOrEmpty(UrlId) ? null : "https://www.virustotal.com/gui/url/" + UrlId; }
        }

        public List<EngineVerdict> Flagged(string category)
        {
            return Engines.Where(e => string.Equals(e.Category, category, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        public static VtReport Parse(string analysisId, string json)
        {
            var r = new VtReport { AnalysisId = analysisId, Status = "unknown" };
            var ser = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            var root = ser.Deserialize<Dictionary<string, object>>(json);

            var urlInfo = Obj(Obj(root, "meta"), "url_info");
            if (urlInfo != null) { r.Url = Str(urlInfo, "url"); r.UrlId = Str(urlInfo, "id"); }

            var attrs = Obj(Obj(root, "data"), "attributes");
            if (attrs == null) return r;

            r.Status = Str(attrs, "status") ?? "unknown";

            long unix;
            if (long.TryParse(Str(attrs, "date"), out unix))
                r.ScanDateUtc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(unix);

            var stats = Obj(attrs, "stats");
            r.Malicious = Int(stats, "malicious");
            r.Suspicious = Int(stats, "suspicious");
            r.Harmless = Int(stats, "harmless");
            r.Undetected = Int(stats, "undetected");
            r.Timeout = Int(stats, "timeout");

            var results = Obj(attrs, "results");
            if (results != null)
            {
                foreach (var kv in results)
                {
                    var e = kv.Value as Dictionary<string, object>;
                    if (e == null) continue;
                    r.Engines.Add(new EngineVerdict
                    {
                        Engine = Str(e, "engine_name") ?? kv.Key,
                        Category = Str(e, "category"),
                        Result = Str(e, "result"),
                        Method = Str(e, "method")
                    });
                }
            }
            return r;
        }

        private static Dictionary<string, object> Obj(Dictionary<string, object> d, string k)
        {
            object v;
            return d != null && d.TryGetValue(k, out v) ? v as Dictionary<string, object> : null;
        }
        private static string Str(Dictionary<string, object> d, string k)
        {
            object v;
            return d != null && d.TryGetValue(k, out v) && v != null ? v.ToString() : null;
        }
        private static int Int(Dictionary<string, object> d, string k)
        {
            int n;
            return int.TryParse(Str(d, k), out n) ? n : 0;
        }
    }

    internal class VtVerdict
    {
        public string Level { get; set; }        // Safe / Warning / Danger / Unknown
        public string Confidence { get; set; }   // None / Low / Medium / High
        public string Finding { get; set; }
        public string Assessment { get; set; }
        public List<string> Reasons { get; private set; }
        public VtVerdict() { Reasons = new List<string>(); }
    }

    internal static class VtVerdictBuilder
    {
        // Имена должны совпадать с ключами в "results" реального JSON, сверяйтесь
        private static readonly HashSet<string> Trusted = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Google Safebrowsing", "Kaspersky", "BitDefender", "ESET", "Sophos",
            "Fortinet", "Avira", "Webroot", "Phishtank", "OpenPhish"
        };
        private const int MinResponding = 10;

        public static VtVerdict Build(VtReport r)
        {
            var v = new VtVerdict();
            v.Finding = r.Malicious + " malicious, " + r.Suspicious + " suspicious (of " + r.TotalEngines + " engines)";

            // Случай 1: сканирование ещё не завершено
            if (!r.IsCompleted)
            {
                v.Level = "Unknown"; v.Confidence = "None";
                v.Assessment = "The scan has not finished (status: " + r.Status + "). No conclusion can be drawn yet. Try again in a moment.";
                return v;
            }

            var bad = r.Flagged("malicious");
            var sus = r.Flagged("suspicious");
            foreach (var e in bad.Concat(sus)) v.Reasons.Add(Explain(e));

            bool trustedHit = bad.Any(e => Trusted.Contains(e.Engine));
            string label = DominantLabel(bad);
            string names = Names(bad);
            string timeoutNote = r.Timeout >= 10 ? " " + r.Timeout + " engines did not respond in time." : "";

            // Случай 2: Danger
            if (r.Malicious >= 3 || (r.Malicious >= 1 && trustedHit))
            {
                v.Level = "Danger"; v.Confidence = "High";
                string by = names.Length > 0 ? names : r.Malicious + " engines";
                if (label == "phishing")
                    v.Assessment = "High risk. " + by + " classified this URL as phishing, usually a fake page built to steal logins or personal data. Do not open it or enter any information. If it came from a message or an email, report it.";
                else if (label == "malware")
                    v.Assessment = "High risk. " + by + " reported this URL as distributing malware. Do not open it or download anything from it. If it came from a message or an email, report it.";
                else
                    v.Assessment = "High risk. " + by + " flagged this URL as malicious. Do not open it or enter any information. If it came from a message or an email, report it.";
                return v;
            }

            // Случай 3: Warning, 1–2 движка сообщили malicious, доверенных движков нет
            if (r.Malicious >= 1)
            {
                v.Level = "Warning";
                v.Confidence = r.Malicious == 2 ? "Medium" : "Low";
                // results[] может быть пустым, хотя stats сообщает о срабатываниях: тогда указываем только количество
                string who = names.Length > 0 ? names : (r.Malicious == 1 ? "1 engine" : r.Malicious + " engines");
                v.Assessment = (r.Malicious == 2 ? "Medium" : "Low") + " confidence. Only " + who + " flagged this URL as " + label
                    + (r.Suspicious > 0 ? ", and " + r.Suspicious + " more marked it suspicious" : "")
                    + ", while " + r.Harmless + " engines reported it as harmless. A few detections can be a false positive, especially on well-known or developer sites. Check that the address is what you expect and avoid entering personal data until you are sure." + timeoutNote;
                return v;
            }

            // Случай 4: Warning, только suspicious
            if (r.Suspicious >= 1)
            {
                v.Level = "Warning"; v.Confidence = "Low";
                string susWho = sus.Count > 0 ? Names(sus) : (r.Suspicious == 1 ? "1 engine" : r.Suspicious + " engines");
                v.Assessment = "Low confidence. " + susWho + " marked this URL as suspicious, but no engine confirmed it as malicious. Treat it with caution and avoid entering personal data." + timeoutNote;
                return v;
            }

            // Случай 5: никто не отметил, но охват низкий
            if (r.Responding < MinResponding)
            {
                v.Level = "Unknown"; v.Confidence = "Low";
                v.Assessment = "No engine flagged this URL, but only " + r.Responding + " engines returned a verdict, so coverage is low. This is common for new or rarely seen URLs. Do not treat it as confirmed safe." + timeoutNote;
                return v;
            }

            // Случай 6: Safe
            v.Level = "Safe"; v.Confidence = "Medium";
            v.Assessment = "No engine flagged this URL (" + r.Harmless + " reported it as harmless). This lowers the risk but is not a guarantee: new or targeted pages may not be listed yet. Stay careful on pages that ask for a password or payment details." + timeoutNote;
            return v;
        }

        private static string DominantLabel(List<EngineVerdict> bad)
        {
            var all = string.Join(" ", bad.Select(e => (e.Result ?? "").ToLowerInvariant()));
            if (all.Contains("phish")) return "phishing";
            if (all.Contains("malware") || all.Contains("trojan") || all.Contains("virus") || all.Contains("ransom")) return "malware";
            if (all.Contains("spam")) return "spam";
            return "malicious";
        }

        private static string Names(List<EngineVerdict> list)
        {
            var n = list.Select(e => e.Engine).Take(5).ToList();
            string s = string.Join(", ", n);
            if (list.Count > 5) s += " and " + (list.Count - 5) + " more";
            return s;
        }

        // "Engine: метка - значение" (используется для Reasons)
        private static string Explain(EngineVerdict e)
        {
            return e.Engine + ": " + e.Result + " - " + Meaning(e);
        }

        // Значение метки. VirusTotal не предоставляет более детальной причины
        internal static string Meaning(EngineVerdict e)
        {
            string res = (e.Result ?? "").ToLowerInvariant();
            string meaning;
            if (res.Contains("phish")) meaning = "reported as a phishing page (a fake page imitating a real service to steal data)";
            else if (res.Contains("malware") || res.Contains("trojan") || res.Contains("virus")) meaning = "reported as hosting or distributing malicious software";
            else if (res.Contains("spam")) meaning = "reported as a source of spam";
            else if (string.Equals(e.Category, "suspicious", StringComparison.OrdinalIgnoreCase)) meaning = "looks unusual but is not confirmed as harmful";
            else meaning = "flagged by this engine's blocklist; VirusTotal does not give a more specific reason";
            return meaning;
        }
    }

    // ------------------------------------------------------------------
    // Данные сообщества из объекта URL VirusTotal (GET /urls/{id}).
    // Сохраняем только поля, которые используются интерфейсом и оценкой риска.
    // ------------------------------------------------------------------
    internal sealed class VtRiskSignal
    {
        public string Text { get; private set; }
        public bool IsStrong { get; private set; }

        public VtRiskSignal(string text, bool isStrong)
        {
            Text = text;
            IsStrong = isStrong;
        }
    }

    internal class VtUrlInfo
    {
        public int? Reputation { get; set; }
        public bool HasVotes { get; set; }
        public int VotesHarmless { get; set; }
        public int VotesMalicious { get; set; }
        public List<KeyValuePair<string, string>> Categories { get; private set; }
        public List<string> Tags { get; private set; }
        public List<string> ThreatNames { get; private set; }
        public DateTime? FirstSeenUtc { get; set; }
        public string LastFinalUrl { get; set; }

        public VtUrlInfo()
        {
            Categories = new List<KeyValuePair<string, string>>();
            Tags = new List<string>();
            ThreatNames = new List<string>();
        }

        private static readonly string[] StrongRiskWords =
            { "phish", "malware", "malicious", "suspicious", "spam", "scam", "fraud" };

        private static readonly string[] WeakCategoryWords =
            { "newly registered", "newly observed" };

        private static readonly DateTime Epoch =
            new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        public static VtUrlInfo Parse(string json)
        {
            if (string.IsNullOrWhiteSpace(json))
                return null;

            var ser = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            var root = ser.Deserialize<Dictionary<string, object>>(json);
            var attrs = Obj(Obj(root, "data"), "attributes");
            if (attrs == null)
                return null;

            var info = new VtUrlInfo();
            long n;

            if (Long(attrs, "reputation", out n))
                info.Reputation = (int)n;

            var votes = Obj(attrs, "total_votes");
            if (votes != null)
            {
                info.HasVotes = true;
                if (Long(votes, "harmless", out n)) info.VotesHarmless = (int)n;
                if (Long(votes, "malicious", out n)) info.VotesMalicious = (int)n;
            }

            var cats = Obj(attrs, "categories");
            if (cats != null)
            {
                foreach (var kv in cats)
                {
                    if (kv.Value == null) continue;

                    string vendor = HtmlScan.Clean(kv.Key, 60);
                    string label = HtmlScan.Clean(kv.Value.ToString(), 80);
                    if (!string.IsNullOrWhiteSpace(vendor) && !string.IsNullOrWhiteSpace(label))
                        info.Categories.Add(new KeyValuePair<string, string>(vendor, label));
                }
            }

            info.Tags.AddRange(Strings(attrs, "tags", 80));
            info.ThreatNames.AddRange(Strings(attrs, "threat_names", 80));
            info.FirstSeenUtc = Time(attrs, "first_submission_date");
            info.LastFinalUrl = HtmlScan.Clean(Str(attrs, "last_final_url"), 300);

            bool hasAnySupportedData =
                info.Reputation.HasValue || info.HasVotes || info.Categories.Count > 0 ||
                info.Tags.Count > 0 || info.ThreatNames.Count > 0 ||
                info.FirstSeenUtc.HasValue || !string.IsNullOrWhiteSpace(info.LastFinalUrl);

            return hasAnySupportedData ? info : null;
        }

        // Каждый сигнал имеет класс: сильный или слабый. Один источник категории
        // создаёт не более одного сигнала, даже если его текст содержит несколько слов.
        public List<VtRiskSignal> RiskSignals()
        {
            var signals = new List<VtRiskSignal>();

            if (Reputation.HasValue && Reputation.Value < 0)
            {
                signals.Add(new VtRiskSignal(
                    "The VirusTotal community reputation score is negative (" + Reputation.Value + ").",
                    false));
            }

            if (HasVotes && VotesMalicious >= 3 && VotesMalicious > VotesHarmless)
            {
                signals.Add(new VtRiskSignal(
                    "More community votes say malicious (" + VotesMalicious +
                    ") than harmless (" + VotesHarmless + "), with at least 3 malicious votes.",
                    false));
            }

            foreach (KeyValuePair<string, string> category in Categories)
            {
                string label = category.Value ?? string.Empty;
                bool strong = StrongRiskWords.Any(w =>
                    label.IndexOf(w, StringComparison.OrdinalIgnoreCase) >= 0);
                bool weak = WeakCategoryWords.Any(w =>
                    label.IndexOf(w, StringComparison.OrdinalIgnoreCase) >= 0);

                if (strong)
                {
                    signals.Add(new VtRiskSignal(
                        "Categorisation service " + category.Key + " labels it as " +
                        HtmlScan.Clean(label, 80) + ".", true));
                }
                else if (weak)
                {
                    signals.Add(new VtRiskSignal(
                        "Categorisation service " + category.Key + " reports " +
                        HtmlScan.Clean(label, 80) + ".", false));
                }
            }

            if (ThreatNames.Count > 0)
            {
                signals.Add(new VtRiskSignal(
                    "VirusTotal lists threat names: " +
                    string.Join(", ", ThreatNames.Take(5).Select(x => HtmlScan.Clean(x, 80))) + ".",
                    true));
            }

            return signals;
        }

        private static Dictionary<string, object> Obj(Dictionary<string, object> d, string k)
        {
            object v;
            return d != null && d.TryGetValue(k, out v) ? v as Dictionary<string, object> : null;
        }

        private static string Str(Dictionary<string, object> d, string k)
        {
            object v;
            return d != null && d.TryGetValue(k, out v) && v != null ? v.ToString() : null;
        }

        private static bool Long(Dictionary<string, object> d, string k, out long n)
        {
            return long.TryParse(Str(d, k), System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture, out n);
        }

        private static DateTime? Time(Dictionary<string, object> d, string k)
        {
            long unix;
            return Long(d, k, out unix) && unix > 0
                ? (DateTime?)Epoch.AddSeconds(unix)
                : null;
        }

        private static IEnumerable<string> Strings(Dictionary<string, object> d, string k, int maxLength)
        {
            object v;
            var list = new List<string>();

            if (d == null || !d.TryGetValue(k, out v) ||
                !(v is System.Collections.IEnumerable) || v is string)
                return list;

            foreach (object item in (System.Collections.IEnumerable)v)
            {
                if (item == null) continue;

                string clean = HtmlScan.Clean(item.ToString(), maxLength);
                if (!string.IsNullOrWhiteSpace(clean))
                    list.Add(clean);
            }

            return list;
        }
    }

    // Заключение карточки "Reputation". Повышает уровень риска, но никогда
    // не понижает уже установленный уровень из-за положительных данных сообщества.
    internal class ReputationEval
    {
        public string Finding { get; set; }
        public string Level { get; set; }
        public string Assessment { get; set; }
        public List<DetailLine> Details { get; set; }

        public static ReputationEval Evaluate(VtReport r, VtVerdict v, VtUrlInfo u)
        {
            if (r == null)
                throw new ArgumentNullException("r");

            var e = CreateBaseline(
                r.Malicious, r.Suspicious, r.Harmless, r.Undetected,
                v == null ? "Unknown" : v.Level,
                v == null || v.Level != "Unknown" ? null : v.Assessment,
                u);

            e.Details = CheckDetails.ForReputation(r, u);
            return e;
        }

        public static ReputationEval Evaluate(ScanResult r, VtUrlInfo u)
        {
            if (r == null)
                throw new ArgumentNullException("r");

            var e = CreateBaseline(
                r.Malicious, r.Suspicious, r.Harmless, r.Undetected,
                "Known",
                null,
                u);

            e.Details = CheckDetails.ForReputation(r, u);
            return e;
        }

        private static ReputationEval CreateBaseline(
            int malicious, int suspicious, int harmless, int undetected,
            string verdictLevel, string assessment, VtUrlInfo urlInfo)
        {
            var e = new ReputationEval
            {
                Finding = harmless + " harmless, " + undetected + " undetected",
                Level = malicious + suspicious > 0 || verdictLevel == "Unknown"
                    ? "Warning" : "Safe",
                Assessment = assessment
            };

            if (urlInfo == null)
                return e;

            if (urlInfo.Reputation.HasValue || urlInfo.HasVotes)
            {
                string score = urlInfo.Reputation.HasValue
                    ? "Score " + urlInfo.Reputation.Value
                    : null;

                string votes = urlInfo.HasVotes
                    ? "votes " + urlInfo.VotesHarmless + " harmless / " +
                      urlInfo.VotesMalicious + " malicious"
                    : null;

                e.Finding = string.IsNullOrEmpty(score)
                    ? votes
                    : string.IsNullOrEmpty(votes) ? score : score + "  ·  " + votes;
            }

            // HomeView hiển thị Finding trong bảng kết quả, vì vậy thêm nhãn
            // categories / threat names ngắn gọn để các tín hiệu chính không bị ẩn.
            var homeSignals = new List<string>();
            if (urlInfo.Categories.Count > 0)
            {
                string categories = string.Join(", ", urlInfo.Categories
                    .Take(2).Select(c => HtmlScan.Clean(c.Value, 50)));
                if (!string.IsNullOrWhiteSpace(categories))
                    homeSignals.Add("categories: " + categories);
            }

            if (urlInfo.ThreatNames.Count > 0)
            {
                string threats = string.Join(", ", urlInfo.ThreatNames
                    .Take(2).Select(t => HtmlScan.Clean(t, 50)));
                if (!string.IsNullOrWhiteSpace(threats))
                    homeSignals.Add("threats: " + threats);
            }

            if (homeSignals.Count > 0)
                e.Finding += "  ·  " + string.Join("  ·  ", homeSignals);

            if (e.Finding.Length > 180)
                e.Finding = e.Finding.Substring(0, 177) + "...";

            List<VtRiskSignal> signals = urlInfo.RiskSignals();
            int strongCount = signals.Count(s => s.IsStrong);
            int weakCount = signals.Count(s => !s.IsStrong);

            if (strongCount >= 2 || (strongCount >= 1 && weakCount >= 1))
                e.Level = "Danger";
            else if (strongCount == 1 || weakCount >= 1)
                e.Level = RaiseLevel(e.Level, "Warning");

            if (signals.Count > 0)
            {
                string reasons = string.Join(" ", signals.Select(s => s.Text));
                e.Assessment = AppendAssessment(e.Assessment, reasons);
            }

            return e;
        }

        private static string RaiseLevel(string current, string requested)
        {
            if (current == "Danger") return current;
            if (requested == "Danger") return requested;
            if (current == "Warning") return current;
            return requested;
        }

        private static string AppendAssessment(string current, string extra)
        {
            if (string.IsNullOrWhiteSpace(extra)) return current;
            return string.IsNullOrWhiteSpace(current) ? extra : current + " " + extra;
        }
    }
}
