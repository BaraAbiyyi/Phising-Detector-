/**
 * LinkGuard Frontend Application Logic
 * Strict security guarantees:
 * - Zero outbound requests to user-submitted URLs (Zero-SSRF).
 * - Inspected URLs are strictly rendered via textContent (never clickable <a>, never innerHTML).
 */

document.addEventListener("DOMContentLoaded", () => {
  // Form & Input Elements
  const scanForm = document.getElementById("scanForm");
  const urlInput = document.getElementById("urlInput");
  const inputShell = document.getElementById("inputShell");
  const urlCharMeta = document.getElementById("urlCharMeta");
  const btnPaste = document.getElementById("btnPaste");
  const btnClear = document.getElementById("btnClear");
  const btnScan = document.getElementById("btnScan");
  const btnText = document.getElementById("btnText");
  const btnSpinner = document.getElementById("btnSpinner");

  // Feedback States
  const loadingBox = document.getElementById("loadingBox");
  const errorBox = document.getElementById("errorBox");
  const errorTitle = document.getElementById("errorTitle");
  const errorMessage = document.getElementById("errorMessage");

  // Result Panel Elements
  const resultContainer = document.getElementById("resultContainer");
  const resultHeader = document.getElementById("resultHeader");
  const resultIcon = document.getElementById("resultIcon");
  const resultRiskBadge = document.getElementById("resultRiskBadge");
  const resultLatency = document.getElementById("resultLatency");
  const resultTitle = document.getElementById("resultTitle");
  const resultSubtitle = document.getElementById("resultSubtitle");
  const resultScore = document.getElementById("resultScore");
  const resultScoreCaption = document.getElementById("resultScoreCaption");
  const riskMarker = document.getElementById("riskMarker");
  const resultUrl = document.getElementById("resultUrl");
  const btnCopyUrl = document.getElementById("btnCopyUrl");
  const copyUrlLabel = document.getElementById("copyUrlLabel");
  const urlAnatomyGrid = document.getElementById("urlAnatomyGrid");
  const urlAnatomyAlert = document.getElementById("urlAnatomyAlert");
  const reasonsList = document.getElementById("reasonsList");
  const actionStepsList = document.getElementById("actionStepsList");
  const resultDisclaimer = document.getElementById("resultDisclaimer");
  const modelVersionPill = document.getElementById("modelVersionPill");
  const btnCheckAnother = document.getElementById("btnCheckAnother");

  // Header, Nav & Model Metadata Elements
  const navToggle = document.getElementById("navToggle");
  const mobileNav = document.getElementById("mobileNav");
  const systemStatus = document.getElementById("systemStatus");
  const headerVersionText = document.getElementById("headerVersionText");
  const footerEngineText = document.getElementById("footerEngineText");

  const MAX_URL_LENGTH = 2048;
  const DEFAULT_HINT = "Mendukung http:// & https:// · Maks. 2.048 karakter";

  // Multi-part public suffixes common in Indonesia and globally
  const MULTI_PART_TLDS = new Set([
    "co.id", "go.id", "ac.id", "or.id", "web.id", "sch.id",
    "my.id", "biz.id", "net.id", "mil.id", "ponpes.id", "desa.id",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "com.sg", "com.my",
    "co.jp", "ne.jp", "or.jp", "com.br", "com.hk", "com.tw",
  ]);

  // Popular brands monitored for subdomain spoofing notices (matches backend list)
  const MONITORED_BRANDS = [
    "klikbca", "bca", "mandiri", "livin", "brimo", "bri", "bni", "cimb", "danamon",
    "shopeepay", "gopay", "linkaja", "jenius", "dana", "ovo", "jago",
    "tokopedia", "shopee", "bukalapak", "blibli", "lazada", "sicepat", "jne",
    "paypal", "google", "apple", "microsoft", "amazon", "facebook",
    "instagram", "whatsapp", "netflix", "telegram", "linkedin", "tiktok",
  ];

  // Human-readable Indonesian labels for top LightGBM features
  const FEATURE_LABELS = {
    length_path: "Panjang jalur (path) URL",
    entropy_url: "Keacakan karakter (Entropi URL)",
    nb_hyphens: "Jumlah tanda hubung (-)",
    length_url: "Panjang total URL",
    ratio_digits_url: "Rasio angka pada URL",
    length_subdomain: "Panjang subdomain",
    entropy_host: "Keacakan karakter hostname",
    nb_slash: "Jumlah garis miring (/)",
    length_registered_domain: "Panjang domain terdaftar",
    length_hostname: "Panjang total hostname",
    nb_dots: "Jumlah tanda titik (.)",
    min_brand_edit_distance: "Jarak kemiripan ejaan merek",
    nb_underscore: "Jumlah garis bawah (_)",
    nb_path_segments: "Jumlah segmen path",
    nb_com: "Kemunculan teks '.com' dalam URL",
    ratio_digits_host: "Rasio angka pada hostname",
    nb_subdomains: "Jumlah tingkat subdomain",
    nb_www: "Kemunculan teks 'www'",
    has_https: "Penggunaan enkripsi HTTPS",
    nb_sensitive_words: "Jumlah kata kunci sensitif",
  };

  let thresholdConfig = {
    low_risk_upper: 0.35,
    high_risk_lower: 0.70,
  };

  let lastInspectedUrl = "";
  let copyResetTimer = null;
  let skeletonTimer = null;

  // Formatters
  function formatPct(value, digits = 1) {
    return `${(value * 100).toFixed(digits).replace(".", ",")}%`;
  }

  function formatDecimal(value, digits = 3) {
    return value.toFixed(digits).replace(".", ",");
  }

  function formatInt(value) {
    return Number(value).toLocaleString("id-ID");
  }

  // Mobile Navigation Toggle
  if (navToggle && mobileNav) {
    navToggle.addEventListener("click", () => {
      const isOpen = !mobileNav.hidden;
      mobileNav.hidden = isOpen;
      navToggle.setAttribute("aria-expanded", String(!isOpen));
      navToggle.setAttribute("aria-label", isOpen ? "Buka menu navigasi" : "Tutup menu navigasi");
    });

    mobileNav.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        mobileNav.hidden = true;
        navToggle.setAttribute("aria-expanded", "false");
        navToggle.setAttribute("aria-label", "Buka menu navigasi");
      });
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !mobileNav.hidden) {
        mobileNav.hidden = true;
        navToggle.setAttribute("aria-expanded", "false");
        navToggle.focus();
      }
    });
  }

  // Hydrate Live Model Info & Health Status
  async function loadModelInfo() {
    try {
      const res = await fetch("/api/model-info");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      const version = data.model_version || "1.0.0";
      const featureCount = data.feature_count || 49;

      if (systemStatus) {
        systemStatus.classList.remove("is-offline");
        systemStatus.classList.add("is-online");
      }
      if (headerVersionText) {
        headerVersionText.textContent = `Sistem Aktif · v${version}`;
      }
      if (footerEngineText) {
        footerEngineText.textContent = `Model Aktif: LightGBM v${version} · ${featureCount} Fitur`;
      }

      // Hydrate thresholds
      if (data.threshold_config) {
        const lowUpper = Number(data.threshold_config.low_risk_upper ?? 0.35);
        const highLower = Number(data.threshold_config.high_risk_lower ?? 0.70);
        thresholdConfig = { low_risk_upper: lowUpper, high_risk_lower: highLower };

        const lowPct = Math.round(lowUpper * 100);
        const highPct = Math.round(highLower * 100);
        setText("thresholdLow", `< ${lowPct}%`);
        setText("thresholdMid", `${lowPct}% – ${highPct}%`);
        setText("thresholdHigh", `≥ ${highPct}%`);
      }

      // Hydrate honest evaluation metrics
      if (data.test_samples) setText("metricTestSamples", formatInt(data.test_samples));
      if (data.train_samples) setText("metricTrainSamples", formatInt(data.train_samples));

      const m = data.metrics_test || {};
      if (typeof m.recall === "number") setText("metricRecall", formatPct(m.recall, 1));
      if (typeof m.precision === "number") setText("metricPrecision", formatPct(m.precision, 1));
      if (typeof m.accuracy === "number") setText("metricAccuracy", formatPct(m.accuracy, 1));
      if (typeof m.roc_auc === "number") setText("metricRocAuc", formatDecimal(m.roc_auc, 3));
      if (typeof m.fpr === "number") setText("metricFpr", formatPct(m.fpr, 1));
      if (typeof m.f1 === "number") setText("metricF1", formatDecimal(m.f1, 3));

      // Hydrate top features disclosure
      if (Array.isArray(data.top_features) && data.top_features.length > 0) {
        const listEl = document.getElementById("topFeaturesList");
        if (listEl) {
          listEl.innerHTML = "";
          data.top_features.slice(0, 8).forEach((item) => {
            const li = document.createElement("li");
            const nameSpan = document.createElement("span");
            nameSpan.textContent = FEATURE_LABELS[item.feature] || item.feature;

            const codeEl = document.createElement("code");
            codeEl.textContent = item.feature;

            li.appendChild(nameSpan);
            li.appendChild(codeEl);
            listEl.appendChild(li);
          });
        }
      }
    } catch (err) {
      if (systemStatus) {
        systemStatus.classList.remove("is-online");
        systemStatus.classList.add("is-offline");
      }
      if (headerVersionText) {
        headerVersionText.textContent = "Server API Offline";
      }
    }
  }
  loadModelInfo();

  function setText(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  }

  // Input State Helpers (Clear button + Character counter)
  function updateInputMeta() {
    if (!urlInput) return;
    const len = urlInput.value.length;
    if (btnClear) {
      btnClear.hidden = len === 0;
    }
    if (btnPaste) {
      btnPaste.hidden = len > 0;
    }

    if (len > MAX_URL_LENGTH) {
      if (urlCharMeta) {
        urlCharMeta.textContent = `${formatInt(len)} / 2.048 karakter — melebihi batas maksimum`;
        urlCharMeta.classList.add("is-error");
      }
      if (inputShell) inputShell.classList.add("has-error");
    } else if (len >= 100) {
      if (urlCharMeta) {
        urlCharMeta.textContent = `${formatInt(len)} / 2.048 karakter`;
        urlCharMeta.classList.remove("is-error");
      }
      if (inputShell) inputShell.classList.remove("has-error");
    } else {
      if (urlCharMeta) {
        urlCharMeta.textContent = DEFAULT_HINT;
        urlCharMeta.classList.remove("is-error");
      }
      if (inputShell) inputShell.classList.remove("has-error");
    }
  }

  // Scanner workspace interactions (only on index.html)
  if (scanForm && urlInput) {
    urlInput.addEventListener("input", () => {
      updateInputMeta();
      if (errorBox && !errorBox.hidden) {
        errorBox.hidden = true;
      }
    });

    // Paste from Clipboard (Progressive Enhancement)
    if (btnPaste) {
      if (!navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
        btnPaste.hidden = true;
      } else {
        btnPaste.addEventListener("click", async () => {
          try {
            const clipText = (await navigator.clipboard.readText()).trim();
            if (clipText) {
              urlInput.value = clipText;
              updateInputMeta();
              urlInput.focus();
            } else {
              if (urlCharMeta) {
                urlCharMeta.textContent = "Clipboard kosong — ketik atau tempel tautan secara manual.";
              }
              urlInput.focus();
            }
          } catch {
            if (urlCharMeta) {
              urlCharMeta.textContent = "Izin clipboard ditolak — gunakan Ctrl+V di kolom input.";
            }
            urlInput.focus();
          }
        });
      }
    }

    // Clear Input Button
    if (btnClear) {
      btnClear.addEventListener("click", () => {
        urlInput.value = "";
        updateInputMeta();
        clearFeedback();
        urlInput.focus();
      });
    }

    // Quick Sample Chips
    document.querySelectorAll(".sample-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        const sampleUrl = chip.getAttribute("data-url");
        if (sampleUrl) {
          urlInput.value = sampleUrl;
          updateInputMeta();
          triggerScan(sampleUrl);
        }
      });
    });

    // Check Another Link Button
    if (btnCheckAnother) {
      btnCheckAnother.addEventListener("click", () => {
        urlInput.value = "";
        updateInputMeta();
        clearFeedback();
        const scannerEl = document.getElementById("scanner");
        if (scannerEl) {
          scannerEl.scrollIntoView({ behavior: "smooth", block: "start" });
        }
        setTimeout(() => urlInput.focus(), 180);
      });
    }

    // Copy Plaintext URL Button
    if (btnCopyUrl) {
      btnCopyUrl.addEventListener("click", async () => {
        if (!lastInspectedUrl) return;
        try {
          await navigator.clipboard.writeText(lastInspectedUrl);
          copyUrlLabel.textContent = "Tersalin";
          btnCopyUrl.classList.add("is-copied");
          clearTimeout(copyResetTimer);
          copyResetTimer = setTimeout(() => {
            copyUrlLabel.textContent = "Salin teks";
            btnCopyUrl.classList.remove("is-copied");
          }, 1800);
        } catch {
          // Fallback selection
          const selection = window.getSelection();
          const range = document.createRange();
          range.selectNodeContents(resultUrl);
          selection.removeAllRanges();
          selection.addRange(range);
          copyUrlLabel.textContent = "Teks dipilih";
          clearTimeout(copyResetTimer);
          copyResetTimer = setTimeout(() => {
            copyUrlLabel.textContent = "Salin teks";
          }, 1800);
        }
      });
    }

    // Form Submission
    scanForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const raw = urlInput.value.trim();

      if (!raw) {
        showError(
          "Kolom tautan masih kosong",
          "Tempel atau ketik alamat link terlebih dahulu (contoh: https://www.klikbca.com/), lalu tekan Periksa Link."
        );
        if (inputShell) inputShell.classList.add("has-error");
        urlInput.focus();
        return;
      }

      if (raw.length > MAX_URL_LENGTH) {
        showError(
          "Tautan terlalu panjang",
          `Panjang URL Anda ${formatInt(raw.length)} karakter. Batas maksimum pemeriksaan adalah 2.048 karakter.`
        );
        if (inputShell) inputShell.classList.add("has-error");
        urlInput.focus();
        return;
      }

      // Client-side early guard for dangerous non-web schemes
      const schemeMatch = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
      if (schemeMatch) {
        const candidate = schemeMatch[1].toLowerCase();
        if (candidate !== "http" && candidate !== "https" && !raw.includes(".")) {
          showError(
            `Skema '${candidate}:' tidak didukung`,
            "Demi keamanan, LinkGuard hanya memeriksa tautan web berawalan http:// atau https://."
          );
          if (inputShell) inputShell.classList.add("has-error");
          urlInput.focus();
          return;
        }
      }

      triggerScan(raw);
    });

    // Initialize input controls state on load & auto-scan if ?url=... passed from /modus
    updateInputMeta();
    const initialParamUrl = new URLSearchParams(window.location.search).get("url");
    if (initialParamUrl && initialParamUrl.trim()) {
      const cleanParamUrl = initialParamUrl.trim();
      urlInput.value = cleanParamUrl;
      updateInputMeta();
      if (window.history && typeof window.history.replaceState === "function") {
        window.history.replaceState({}, "", "/#scanner");
      }
      triggerScan(cleanParamUrl);
    }
  }

  // Interactive Modus "Uji di scanner" fallback for any button with [data-test-url]
  document.querySelectorAll("[data-test-url]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetUrl = btn.getAttribute("data-test-url");
      if (!targetUrl) return;
      if (scanForm && urlInput) {
        urlInput.value = targetUrl;
        updateInputMeta();
        const scannerEl = document.getElementById("scanner");
        if (scannerEl) {
          scannerEl.scrollIntoView({ behavior: "smooth", block: "start" });
        }
        triggerScan(targetUrl);
      } else {
        window.location.href = `/?url=${encodeURIComponent(targetUrl)}#scanner`;
      }
    });
  });

  async function triggerScan(url) {
    clearFeedback();
    setLoading(true);
    const t0 = performance.now();

    try {
      const response = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });

      const elapsedMs = Math.max(1, Math.round(performance.now() - t0));
      let data = {};
      try {
        data = await response.json();
      } catch {
        data = {};
      }

      if (!response.ok) {
        if (response.status === 429) {
          const retryAfter = response.headers.get("Retry-After");
          const waitHint = retryAfter ? ` Coba kembali dalam ${retryAfter} detik.` : " Tunggu sebentar lalu coba kembali.";
          throw {
            title: "Batas pemeriksaan sementara tercapai",
            message: `${data.detail || "Terlalu banyak permintaan dari perangkat ini."}${waitHint}`,
          };
        }
        if (response.status === 413) {
          throw {
            title: "Tautan melebihi batas panjang",
            message: data.detail || "URL melebihi batas 2.048 karakter.",
          };
        }
        if (response.status === 400 || response.status === 422) {
          throw {
            title: "Format tautan tidak dapat diproses",
            message: data.detail || "Pastikan tautan memiliki nama domain yang valid dan memakai awalan http:// atau https://.",
          };
        }
        throw {
          title: "Server deteksi mengalami kendala",
          message: data.detail || "Terjadi kesalahan saat memproses tautan. Silakan coba lagi beberapa saat.",
        };
      }

      displayResult(data, elapsedMs);
    } catch (err) {
      if (err && err.title && err.message) {
        showError(err.title, err.message);
      } else {
        showError(
          "Gagal terhubung ke server deteksi",
          "Pastikan koneksi Anda aktif dan server LinkGuard sedang berjalan, lalu coba periksa kembali."
        );
      }
    } finally {
      setLoading(false);
    }
  }

  /**
   * Pure client-side URL structure dissection (Zero network calls).
   * Helps Indonesian users immediately spot the real registered domain vs deceptive subdomains.
   */
  function parseUrlAnatomy(rawUrl) {
    const trimmed = (rawUrl || "").trim();
    const hadExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
    let normalized = trimmed;
    if (!hadExplicitScheme) {
      normalized = trimmed.startsWith("//") ? `http:${trimmed}` : `http://${trimmed}`;
    }

    try {
      const parsed = new URL(normalized);
      const scheme = parsed.protocol.replace(":", "").toLowerCase();
      const host = parsed.hostname.toLowerCase();
      const port = parsed.port ? `:${parsed.port}` : "";
      const hasUserinfo = Boolean(parsed.username || parsed.password || trimmed.includes("@"));
      const pathAndQuery = `${parsed.pathname || "/"}${parsed.search || ""}`;
      const isPunycode = host.includes("xn--");

      // Check IPv4 / IPv6
      const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
      const isIpv6 = host.startsWith("[") && host.endsWith("]");
      const isIp = isIpv4 || isIpv6;

      let subdomain = "";
      let registeredDomain = host;

      if (!isIp && host.includes(".")) {
        const labels = host.split(".").filter(Boolean);
        const lastTwo = labels.slice(-2).join(".");
        if (labels.length >= 3 && MULTI_PART_TLDS.has(lastTwo)) {
          registeredDomain = labels.slice(-3).join(".");
          subdomain = labels.slice(0, -3).join(".");
        } else if (labels.length >= 2) {
          registeredDomain = labels.slice(-2).join(".");
          subdomain = labels.slice(0, -2).join(".");
        }
      }

      // Check brand presence inside subdomain while not matching registered domain root
      const domainRoot = registeredDomain.split(".")[0] || "";
      let spoofedBrand = null;
      if (subdomain && !isIp) {
        const subLower = subdomain.toLowerCase();
        for (const brand of MONITORED_BRANDS) {
          if (subLower.includes(brand) && domainRoot !== brand && !domainRoot.startsWith(brand)) {
            spoofedBrand = brand;
            break;
          }
        }
      }

      return {
        valid: true,
        scheme,
        hadExplicitScheme,
        subdomain,
        registeredDomain: `${registeredDomain}${port}`,
        pathAndQuery,
        isIp,
        isPunycode,
        hasUserinfo,
        spoofedBrand,
      };
    } catch {
      return { valid: false };
    }
  }

  function renderUrlAnatomy(rawUrl) {
    urlAnatomyGrid.innerHTML = "";
    urlAnatomyAlert.hidden = true;
    urlAnatomyAlert.textContent = "";

    const info = parseUrlAnatomy(rawUrl);
    if (!info.valid) {
      const fallback = document.createElement("div");
      fallback.className = "anatomy-cell";
      const lbl = document.createElement("span");
      lbl.className = "anatomy-cell-label";
      lbl.textContent = "Struktur alamat";
      const val = document.createElement("span");
      val.className = "anatomy-cell-value";
      val.textContent = "Format URL tidak standar sehingga tidak dapat dipisah ke komponen baku.";
      fallback.appendChild(lbl);
      fallback.appendChild(val);
      urlAnatomyGrid.appendChild(fallback);
      return info;
    }

    const parts = [
      {
        label: "Protokol",
        value: `${info.scheme}://`,
        note: info.scheme === "https"
          ? "Terenkripsi (HTTPS)"
          : info.hadExplicitScheme
            ? "Tidak terenkripsi (HTTP)"
            : "Tanpa protokol — dianggap HTTP",
        tone: info.scheme === "https" ? "is-safe" : "is-warn",
      },
      {
        label: "Subdomain",
        value: info.subdomain || "— (tidak ada)",
        note: info.spoofedBrand
          ? "Memuat nama merek, tetapi bukan pemilik domain"
          : info.subdomain && info.subdomain !== "www"
            ? "Bagian depan ini bisa dibuat bebas oleh siapa saja"
            : "Tidak ada subdomain tambahan",
        tone: info.spoofedBrand ? "is-danger" : (info.subdomain && info.subdomain !== "www" ? "is-warn" : "is-neutral"),
      },
      {
        label: "Domain tujuan asli",
        value: info.registeredDomain,
        note: info.isIp
          ? "Alamat IP langsung, bukan nama domain resmi"
          : "Situs sebenarnya yang akan Anda buka",
        tone: info.isIp || info.isPunycode ? "is-danger" : "is-primary",
      },
      {
        label: "Jalur (Path & Query)",
        value: info.pathAndQuery.length > 56 ? `${info.pathAndQuery.slice(0, 56)}…` : info.pathAndQuery,
        note: info.pathAndQuery === "/" ? "Halaman utama domain" : "Lokasi halaman di dalam domain tujuan",
        tone: "is-neutral",
      },
    ];

    parts.forEach((part) => {
      const cell = document.createElement("div");
      cell.className = `anatomy-cell ${part.tone}`;

      const lbl = document.createElement("span");
      lbl.className = "anatomy-cell-label";
      lbl.textContent = part.label;

      const val = document.createElement("code");
      val.className = "anatomy-cell-value";
      val.textContent = part.value;

      const note = document.createElement("span");
      note.className = "anatomy-cell-note";
      note.textContent = part.note;

      cell.appendChild(lbl);
      cell.appendChild(val);
      cell.appendChild(note);
      urlAnatomyGrid.appendChild(cell);
    });

    // High-impact contextual warning when a specific deception trick is spotted
    const alerts = [];
    if (info.spoofedBrand) {
      alerts.push(
        `Perhatian: Subdomain menyisipkan nama "${info.spoofedBrand}", tetapi browser sebenarnya mengarahkan Anda ke domain "${info.registeredDomain}".`
      );
    }
    if (info.hasUserinfo) {
      alerts.push(
        `Tautan mengandung karakter "@" yang sering dipakai untuk mengecoh pembaca agar mengira teks di depan adalah alamat situs.`
      );
    }
    if (info.isPunycode) {
      alerts.push(
        `Domain memakai awalan Punycode (xn--) yang berpotensi menyamarkan karakter agar mirip huruf latin biasa.`
      );
    }
    if (info.isIp) {
      alerts.push(
        `Tautan langsung mengarah ke alamat IP (${info.registeredDomain}) tanpa nama domain resmi.`
      );
    }

    if (alerts.length > 0) {
      urlAnatomyAlert.textContent = alerts.join(" ");
      urlAnatomyAlert.hidden = false;
    }

    return info;
  }

  function getActionSteps(risk, anatomy) {
    const dest = anatomy && anatomy.valid && anatomy.registeredDomain ? anatomy.registeredDomain : "domain tujuan";

    if (risk === "high") {
      return [
        "Jangan mengklik tautan ini dan jangan memasukkan PIN, kata sandi, nomor kartu, maupun kode OTP.",
        "Hapus pesan yang berisi tautan tersebut, lalu blokir pengirim jika berasal dari kontak tidak dikenal.",
        "Jika pesan mengatasnamakan bank, ekspedisi, atau marketplace, buka aplikasi resminya langsung secara manual.",
        "Sudah telanjur memasukkan data? Segera ganti kata sandi/PIN Anda dan hubungi call center resmi terkait.",
      ];
    }

    if (risk === "medium") {
      return [
        `Cocokkan domain tujuan asli (${dest}) dengan situs resmi institusi atau layanan yang dimaksud.`,
        "Hindari login atau mengisi data pribadi langsung dari tautan ini sebelum keasliannya terkonfirmasi.",
        "Pastikan kebenaran promo, tagihan, atau notifikasi lewat aplikasi resmi atau layanan pelanggan resmi.",
      ];
    }

    return [
      "Pola teks URL tidak menunjukkan trik pemalsuan umum, namun tetap pastikan Anda mengenal pengirim tautan ini.",
      "Tetap waspada apabila halaman yang dibuka tiba-tiba meminta kode OTP, PIN, atau data sensitif secara tidak wajar.",
      "Ingat bahwa pemeriksaan ini hanya menilai struktur teks URL, bukan isi halaman web tujuan.",
    ];
  }

  function createSvgIcon(type) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    const size = type.startsWith("bullet") ? "16" : "22";
    svg.setAttribute("width", size);
    svg.setAttribute("height", size);
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2.1");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");

    const addEl = (tag, attrs) => {
      const el = document.createElementNS(ns, tag);
      Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, v));
      svg.appendChild(el);
    };

    if (type === "high") {
      addEl("path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" });
      addEl("line", { x1: "12", y1: "8", x2: "12", y2: "12" });
      addEl("line", { x1: "12", y1: "16", x2: "12.01", y2: "16" });
    } else if (type === "medium") {
      addEl("path", { d: "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" });
      addEl("line", { x1: "12", y1: "9", x2: "12", y2: "13" });
      addEl("line", { x1: "12", y1: "17", x2: "12.01", y2: "17" });
    } else if (type === "low") {
      addEl("path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" });
      addEl("polyline", { points: "9 12 11 14 15 10" });
    } else if (type === "bullet-safe") {
      addEl("polyline", { points: "20 6 9 17 4 12" });
    } else {
      addEl("circle", { cx: "12", cy: "12", r: "9" });
      addEl("line", { x1: "12", y1: "8", x2: "12", y2: "12" });
      addEl("line", { x1: "12", y1: "16", x2: "12.01", y2: "16" });
    }

    return svg;
  }

  function displayResult(data, elapsedMs) {
    const risk = (data.risk_level || "low").toLowerCase();
    const score = Math.min(Math.max(Number(data.score || 0), 0), 1);
    const scorePct = formatPct(score, 1);

    lastInspectedUrl = data.url || "";

    // Configure Verdict Header
    resultHeader.className = `result-verdict risk-${risk}`;
    resultIcon.innerHTML = "";
    resultIcon.appendChild(createSvgIcon(risk));

    if (risk === "high") {
      resultRiskBadge.textContent = "Risiko Tinggi";
      resultTitle.textContent = "Terindikasi kuat sebagai phishing";
      resultSubtitle.textContent = "Struktur alamat memiliki pola kuat situs tiruan atau pemancing kredensial. Sebaiknya jangan dibuka.";
    } else if (risk === "medium") {
      resultRiskBadge.textContent = "Risiko Sedang";
      resultTitle.textContent = "Perlu diperiksa lebih teliti";
      resultSubtitle.textContent = "Ditemukan beberapa sinyal anomali pada struktur tautan. Pastikan keaslian domain tujuan sebelum melanjutkan.";
    } else {
      resultRiskBadge.textContent = "Risiko Rendah";
      resultTitle.textContent = "Pola alamat terlihat wajar";
      resultSubtitle.textContent = "Tidak ditemukan pola manipulasi domain atau kata pancingan phishing yang mencolok pada teks URL.";
    }

    resultScore.textContent = scorePct;
    resultScoreCaption.textContent = "Skor indikasi phishing";
    resultLatency.textContent = `Diperiksa dalam ${elapsedMs} ms`;

    // STRICT RULE: Plaintext ONLY (NEVER wrap in <a>)
    resultUrl.textContent = data.url || "";

    // Client-side URL Anatomy Dissection
    const anatomy = renderUrlAnatomy(data.url || "");

    // Diagnostic Reasons (XSS-safe DOM nodes)
    reasonsList.innerHTML = "";
    const reasons = Array.isArray(data.reasons) && data.reasons.length > 0
      ? data.reasons
      : ["Analisis selesai berdasarkan 49 sinyal struktur alamat."];

    reasons.forEach((reason) => {
      const li = document.createElement("li");
      li.className = `reason-row is-${risk}`;

      const bullet = document.createElement("span");
      bullet.className = "reason-icon";
      bullet.appendChild(createSvgIcon(risk === "low" ? "bullet-safe" : "bullet-alert"));

      const textSpan = document.createElement("span");
      textSpan.textContent = reason;

      li.appendChild(bullet);
      li.appendChild(textSpan);
      reasonsList.appendChild(li);
    });

    // Tailored Actionable Next Steps
    actionStepsList.innerHTML = "";
    const steps = getActionSteps(risk, anatomy);
    steps.forEach((stepText, idx) => {
      const li = document.createElement("li");
      const num = document.createElement("span");
      num.className = "step-index";
      num.textContent = String(idx + 1);

      const copy = document.createElement("span");
      copy.textContent = stepText;

      li.appendChild(num);
      li.appendChild(copy);
      actionStepsList.appendChild(li);
    });

    // Disclaimer & Model Version
    resultDisclaimer.textContent =
      data.disclaimer ||
      "Hasil ini merupakan perkiraan berbasis model machine learning pada struktur URL, bukan jaminan mutlak.";
    if (modelVersionPill) {
      modelVersionPill.textContent = `Versi model: ${data.model_version || "1.0.0"}`;
    }

    // Reveal panel and glide calibrated risk marker smoothly to target score
    resultContainer.hidden = false;
    if (riskMarker) {
      const clampedLeft = Math.min(Math.max(score * 100, 1.5), 98.5);
      riskMarker.style.left = "0%";
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          riskMarker.style.left = `${clampedLeft}%`;
        });
      });
    }

    resultContainer.scrollIntoView({
      behavior: "smooth",
      block: window.innerWidth <= 768 ? "start" : "nearest",
    });
  }

  function setLoading(isLoading) {
    btnScan.disabled = isLoading;
    urlInput.readOnly = isLoading;

    if (isLoading) {
      btnText.textContent = "Memeriksa...";
      btnSpinner.hidden = false;
      clearTimeout(skeletonTimer);
      // Avoid layout flash on fast (< 120ms) inference; show skeleton only for slower requests
      skeletonTimer = setTimeout(() => {
        if (btnScan.disabled) {
          loadingBox.hidden = false;
        }
      }, 120);
    } else {
      clearTimeout(skeletonTimer);
      btnText.textContent = "Periksa Link";
      btnSpinner.hidden = true;
      loadingBox.hidden = true;
    }
  }

  function showError(title, msg) {
    errorTitle.textContent = title;
    errorMessage.textContent = msg;
    errorBox.hidden = false;
  }

  function clearFeedback() {
    errorBox.hidden = true;
    loadingBox.hidden = true;
    resultContainer.hidden = true;
    inputShell.classList.remove("has-error");
  }

  // Staggered Fade-Up Scroll Reveal across all pages (/, /modus, /tentang-kami)
  function initScrollReveal() {
    if (
      typeof IntersectionObserver === "undefined" ||
      (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches)
    ) {
      return;
    }

    const revealGroups = [
      // Home (/)
      { container: ".scanner-workspace", items: [".scanner-intro", ".scanner-card", ".samples-bar"], stepMs: 90 },
      { container: "#cara-kerja", items: [".how-header"], stepMs: 0 },
      { container: ".how-steps-flow", items: [".how-step-item", ".how-step-arrow"], stepMs: 75 },
      { container: "#mekanisme-analisis", items: [".how-header"], stepMs: 0 },
      { container: ".how-cards-row", items: [".how-ref-card"], stepMs: 85 },
      { container: "#jaminan-keamanan", items: [".section-header-left", ".guarantees-character"], stepMs: 85 },
      { container: ".guarantees-grid", items: [".guarantee-card"], stepMs: 90 },
      { container: "#faq", items: [".faq-header"], stepMs: 0 },
      { container: ".faq-list", items: [".faq-item"], stepMs: 65 },
      { container: "#merek-terpantau", items: [".brand-marquee-lead", ".brand-marquee"], stepMs: 90 },
      // Modus Penipuan (/modus)
      { container: ".page-intro-band", items: [".section-header-left"], stepMs: 0 },
      { container: ".url-guide-sample", items: [".ug-part"], stepMs: 75 },
      { container: ".url-guide-banner", items: [".url-guide-takeaway"], stepMs: 0 },
      { container: ".section-modus-list", items: [".section-header-left"], stepMs: 0 },
      { container: ".modus-ledger", items: [".modus-row"], stepMs: 90 },
      // Tentang Kami (/tentang-kami)
      { container: ".about-highlight-bar", items: [".about-highlight-item"], stepMs: 85 },
      { container: ".section-about-pillars", items: [".section-header-left"], stepMs: 0 },
      { container: ".about-grid", items: [".about-card"], stepMs: 90 },
      { container: ".section-about-tech", items: [".section-header-left"], stepMs: 0 },
      { container: ".about-tech-grid", items: [".about-tech-card"], stepMs: 90 },
      // Shared Footer
      { container: ".site-footer", items: [".footer-top", ".footer-bottom"], stepMs: 90 },
    ];

    const tracked = new Set();
    const elementMeta = new Map();

    revealGroups.forEach((group) => {
      const containerEl = document.querySelector(group.container);
      if (!containerEl) return;

      const selector = group.items.join(", ");
      const nodes = Array.from(containerEl.querySelectorAll(selector));
      let idx = 0;

      nodes.forEach((el) => {
        if (tracked.has(el)) return;
        tracked.add(el);
        const delayMs = Math.min(idx * group.stepMs, 420);
        idx += 1;
        elementMeta.set(el, { delayMs, stepMs: group.stepMs });
      });
    });

    if (tracked.size === 0) return;

    const triggerReveal = (el, delayMs) => {
      if (!el.classList.contains("scroll-reveal-pending")) return;
      el.style.setProperty("--reveal-delay", `${delayMs}ms`);
      el.classList.remove("scroll-reveal-pending");
      el.classList.add("scroll-reveal-visible");

      const cleanup = () => {
        el.classList.remove("scroll-reveal-visible");
        el.style.removeProperty("--reveal-delay");
      };

      el.addEventListener("animationend", cleanup, { once: true });
      // Fallback cleanup in case animationend is skipped
      setTimeout(cleanup, delayMs + 700);
    };

    const observer = new IntersectionObserver(
      (entries) => {
        const entering = entries
          .filter((entry) => entry.isIntersecting || entry.boundingClientRect.top < 0)
          .sort((a, b) => {
            const topDiff = a.boundingClientRect.top - b.boundingClientRect.top;
            return Math.abs(topDiff) > 12 ? topDiff : a.boundingClientRect.left - b.boundingClientRect.left;
          });

        let visibleBatchIdx = 0;
        entering.forEach((entry) => {
          const el = entry.target;
          observer.unobserve(el);
          if (entry.boundingClientRect.bottom <= 0) {
            triggerReveal(el, 0);
            return;
          }
          const meta = elementMeta.get(el);
          const stepMs = meta && meta.stepMs > 0 ? meta.stepMs : 80;
          const delayMs = Math.min(visibleBatchIdx * stepMs, 360);
          visibleBatchIdx += 1;
          triggerReveal(el, delayMs);
        });
      },
      {
        threshold: 0.04,
        rootMargin: "0px 0px 0px 0px",
      }
    );

    const sweepVisibleOrPassed = () => {
      const vh = window.innerHeight || document.documentElement.clientHeight;
      const atBottom = window.scrollY + vh >= document.documentElement.scrollHeight - 4;
      let batchIdx = 0;

      tracked.forEach((el) => {
        if (!el.classList.contains("scroll-reveal-pending")) return;
        const rect = el.getBoundingClientRect();
        if (rect.bottom <= 0) {
          observer.unobserve(el);
          triggerReveal(el, 0);
        } else if (rect.top < vh || atBottom) {
          observer.unobserve(el);
          const meta = elementMeta.get(el);
          const stepMs = meta && meta.stepMs > 0 ? meta.stepMs : 80;
          const delayMs = Math.min(batchIdx * stepMs, 360);
          batchIdx += 1;
          triggerReveal(el, delayMs);
        }
      });
    };

    let scrollSweepScheduled = false;
    window.addEventListener(
      "scroll",
      () => {
        if (scrollSweepScheduled) return;
        scrollSweepScheduled = true;
        requestAnimationFrame(() => {
          scrollSweepScheduled = false;
          sweepVisibleOrPassed();
        });
      },
      { passive: true }
    );

    const viewportH = window.innerHeight || document.documentElement.clientHeight;
    let initialIdx = 0;

    tracked.forEach((el) => {
      const rect = el.getBoundingClientRect();
      // Elements already scrolled past above the viewport stay visible immediately
      if (rect.bottom < 0) {
        return;
      }

      el.classList.add("scroll-reveal-pending");

      if (rect.top < viewportH * 0.98) {
        const meta = elementMeta.get(el);
        const stepMs = meta && meta.stepMs > 0 ? meta.stepMs : 80;
        const delayMs = Math.min(initialIdx * stepMs, 320);
        initialIdx += 1;
        requestAnimationFrame(() => triggerReveal(el, delayMs));
      } else {
        observer.observe(el);
      }
    });
  }

  initScrollReveal();

});
