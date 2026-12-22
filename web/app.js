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
  const errorActions = document.getElementById("errorActions");
  const btnErrorLogin = document.getElementById("btnErrorLogin");

  // Account, Quota & Pricing Elements
  const btnOpenAuth = document.getElementById("btnOpenAuth");
  const authUserPill = document.getElementById("authUserPill");
  const authUserName = document.getElementById("authUserName");
  const authPlanBadge = document.getElementById("authPlanBadge");
  const btnLogout = document.getElementById("btnLogout");
  const scannerQuotaPill = document.getElementById("scannerQuotaPill");
  const scannerQuotaText = document.getElementById("scannerQuotaText");
  const scannerQuotaLink = document.getElementById("scannerQuotaLink");
  const pricingStatusText = document.getElementById("pricingStatusText");
  const btnPricingAuth = document.getElementById("btnPricingAuth");
  const pricingFeedback = document.getElementById("pricingFeedback");

  // Result Panel Elements
  const resultContainer = document.getElementById("resultContainer");
  const resultHeader = document.getElementById("resultHeader");
  const resultIcon = document.getElementById("resultIcon");
  const resultRiskBadge = document.getElementById("resultRiskBadge");
  const resultLatency = document.getElementById("resultLatency");
  const resultTitle = document.getElementById("resultTitle");
  const resultSubtitle = document.getElementById("resultSubtitle");
  const resultUrl = document.getElementById("resultUrl");
  const btnCopyUrl = document.getElementById("btnCopyUrl");
  const copyUrlLabel = document.getElementById("copyUrlLabel");
  const urlAnatomyGrid = document.getElementById("urlAnatomyGrid");
  const urlAnatomyAlert = document.getElementById("urlAnatomyAlert");
  const reasonsList = document.getElementById("reasonsList");
  const actionStepsList = document.getElementById("actionStepsList");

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

  let authState = {
    authenticated: false,
    user: null,
    quota: {
      plan: "free",
      plan_name: "Gratis",
      limit: 2,
      used: 0,
      remaining: 2,
      unlimited: false,
      is_guest: true,
      period_label: "uji coba",
    },
  };
  let pendingPlanAfterAuth = null;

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
        headers: {
          "Content-Type": "application/json",
          "X-LinkGuard-Client": "web",
        },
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
        if (response.status === 403) {
          if (authState.quota && !authState.quota.unlimited) {
            authState.quota.remaining = 0;
            renderAuthAndQuota();
          }
          throw {
            title: "Kuota deteksi habis",
            message:
              data.detail ||
              "Batas pemeriksaan link pada paket Anda sudah habis. Upgrade paket langganan untuk melanjutkan.",
            showQuotaCta: true,
          };
        }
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

      if (data.quota) {
        authState.quota = data.quota;
        renderAuthAndQuota();
      }
      displayResult(data, elapsedMs);
    } catch (err) {
      if (err && err.title && err.message) {
        showError(err.title, err.message, { showQuotaCta: Boolean(err.showQuotaCta) });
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

  function getActionSteps(isPhishing) {
    if (isPhishing) {
      return [
        "Jangan mengklik tautan ini dan jangan memasukkan PIN, kata sandi, nomor kartu, maupun kode OTP.",
        "Hapus pesan yang berisi tautan tersebut, lalu blokir pengirim jika berasal dari kontak tidak dikenal.",
        "Jika pesan mengatasnamakan bank, ekspedisi, atau marketplace, buka aplikasi resminya langsung secara manual.",
        "Sudah telanjur memasukkan data? Segera ganti kata sandi/PIN Anda dan hubungi call center resmi terkait.",
      ];
    }

    return [
      "Tautan terlihat aman, namun tetap pastikan Anda mengenal pengirim atau sumber tautan ini.",
      "Tetap waspada apabila halaman yang dibuka tiba-tiba meminta kode OTP, PIN, atau data sensitif secara tidak wajar.",
      "Ingat bahwa pemeriksaan ini menilai struktur teks URL, bukan isi halaman web tujuan.",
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
    const score = Math.min(Math.max(Number(data.score || 0), 0), 1);
    const isPhishing = (data.label || "").toLowerCase() === "phishing" || score >= 0.5;
    const verdictTone = isPhishing ? "high" : "low";

    lastInspectedUrl = data.url || "";

    // Configure Binary Verdict Header (Phishing / Aman)
    resultHeader.className = `result-verdict risk-${verdictTone}`;
    resultIcon.innerHTML = "";
    resultIcon.appendChild(createSvgIcon(verdictTone));

    if (isPhishing) {
      resultRiskBadge.textContent = "Phishing";
      resultTitle.textContent = "Link Phishing";
      resultSubtitle.textContent = "Tautan ini terdeteksi sebagai phishing. Sebaiknya jangan dibuka dan jangan masukkan data pribadi.";
    } else {
      resultRiskBadge.textContent = "Aman";
      resultTitle.textContent = "Link Aman";
      resultSubtitle.textContent = "Tautan ini aman dan tidak ditemukan tanda-tanda phishing pada struktur alamatnya.";
    }

    resultLatency.textContent = `Diperiksa dalam ${elapsedMs} ms`;

    // STRICT RULE: Plaintext ONLY (NEVER wrap in <a>)
    resultUrl.textContent = data.url || "";

    // Client-side URL Anatomy Dissection
    renderUrlAnatomy(data.url || "");

    // Diagnostic Reasons (XSS-safe DOM nodes)
    reasonsList.innerHTML = "";
    const reasons = Array.isArray(data.reasons) && data.reasons.length > 0
      ? data.reasons
      : ["Analisis selesai berdasarkan 49 sinyal struktur alamat."];

    reasons.forEach((reason) => {
      const li = document.createElement("li");
      li.className = `reason-row is-${verdictTone}`;

      const bullet = document.createElement("span");
      bullet.className = "reason-icon";
      bullet.appendChild(createSvgIcon(isPhishing ? "bullet-alert" : "bullet-safe"));

      const textSpan = document.createElement("span");
      textSpan.textContent = reason;

      li.appendChild(bullet);
      li.appendChild(textSpan);
      reasonsList.appendChild(li);
    });

    // Tailored Actionable Next Steps
    actionStepsList.innerHTML = "";
    const steps = getActionSteps(isPhishing);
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

    // Reveal panel
    resultContainer.hidden = false;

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

  function showError(title, msg, options = {}) {
    errorTitle.textContent = title;
    errorMessage.textContent = msg;
    if (errorActions) {
      errorActions.hidden = !options.showQuotaCta;
    }
    if (btnErrorLogin) {
      btnErrorLogin.hidden = Boolean(authState.authenticated);
    }
    errorBox.hidden = false;
  }

  function clearFeedback() {
    errorBox.hidden = true;
    if (errorActions) errorActions.hidden = true;
    loadingBox.hidden = true;
    resultContainer.hidden = true;
    inputShell.classList.remove("has-error");
  }

  // =========================================================================
  // Account Authentication (Login / Register / Logout) & Subscription Quotas
  // =========================================================================
  const PLAN_LABELS = {
    free: "Gratis",
    plus: "Plus",
    pro: "Pro",
    ultra: "Ultra",
  };

  function formatQuotaSummary(quota) {
    if (!quota) return "Gratis · Sisa 2/2 uji coba";
    const planName = quota.plan_name || PLAN_LABELS[quota.plan] || "Gratis";
    if (quota.unlimited) {
      return `${planName} · Deteksi Unlimited`;
    }
    const limit = Number(quota.limit ?? 2);
    const remaining = Math.max(0, Number(quota.remaining ?? 0));
    if (quota.plan === "free") {
      return `Gratis · Sisa ${remaining}/${limit} uji coba`;
    }
    return `${planName} · Sisa ${remaining}/${limit} bulan ini`;
  }

  function renderAuthAndQuota() {
    const { authenticated, user, quota } = authState;

    if (btnOpenAuth) btnOpenAuth.hidden = authenticated;
    if (authUserPill) authUserPill.hidden = !authenticated;
    if (btnLogout) btnLogout.hidden = !authenticated;

    if (authenticated && user) {
      if (authUserName) authUserName.textContent = user.name;
      if (authPlanBadge) {
        authPlanBadge.textContent = user.plan_name || PLAN_LABELS[user.plan] || "Gratis";
        authPlanBadge.dataset.plan = user.plan || "free";
      }
    }

    if (scannerQuotaPill && scannerQuotaText && quota) {
      scannerQuotaText.textContent = formatQuotaSummary(quota);
      const isEmpty = !quota.unlimited && Number(quota.remaining ?? 0) <= 0;
      scannerQuotaPill.classList.toggle("is-empty", isEmpty);
      scannerQuotaPill.classList.toggle("is-unlimited", Boolean(quota.unlimited));
      if (scannerQuotaLink) {
        scannerQuotaLink.hidden = Boolean(quota.unlimited);
        scannerQuotaLink.textContent = isEmpty ? "Upgrade Sekarang" : "Upgrade";
      }
    }

    if (pricingStatusText && quota) {
      pricingStatusText.textContent = "";
      if (authenticated && user) {
        const strongName = document.createElement("strong");
        strongName.textContent = user.name;
        const strongPlan = document.createElement("strong");
        strongPlan.textContent = quota.plan_name || "Gratis";
        pricingStatusText.append("Masuk sebagai ", strongName, " · Paket aktif: ", strongPlan, " · ");
        if (quota.unlimited) {
          pricingStatusText.append("Deteksi Unlimited");
        } else {
          pricingStatusText.append(`Sisa ${quota.remaining}/${quota.limit} deteksi`);
        }
      } else {
        const strongPlan = document.createElement("strong");
        strongPlan.textContent = "Gratis";
        pricingStatusText.append(
          "Mode Tamu · Paket aktif: ",
          strongPlan,
          ` · Sisa ${quota.remaining ?? 2}/${quota.limit ?? 2} uji coba`
        );
      }
    }

    if (btnPricingAuth) {
      btnPricingAuth.hidden = authenticated;
    }

    const activePlan = (quota && quota.plan) || "free";
    document.querySelectorAll(".pricing-card[data-plan]").forEach((card) => {
      const cardPlan = card.getAttribute("data-plan");
      const isCurrent = authenticated && cardPlan === activePlan;
      card.classList.toggle("is-current-plan", isCurrent);

      const badge = card.querySelector(`[data-active-badge="${cardPlan}"]`);
      if (badge) badge.hidden = !isCurrent;

      const btn = card.querySelector(`[data-select-plan="${cardPlan}"]`);
      if (btn) {
        btn.disabled = isCurrent;
        btn.textContent = isCurrent
          ? "Paket Aktif Saat Ini"
          : `Pilih Paket ${PLAN_LABELS[cardPlan] || cardPlan}`;
      }
    });
  }

  async function fetchAuthState() {
    try {
      const resp = await fetch("/api/auth/me", { credentials: "same-origin" });
      if (!resp.ok) return;
      const data = await resp.json();
      authState = {
        authenticated: Boolean(data.authenticated),
        user: data.user || null,
        quota: data.quota || authState.quota,
      };
      renderAuthAndQuota();
    } catch {
      renderAuthAndQuota();
    }
  }

  let authModalEl = null;

  function ensureAuthModal() {
    if (authModalEl) return authModalEl;

    const backdrop = document.createElement("div");
    backdrop.className = "auth-modal-backdrop";
    backdrop.id = "authModalBackdrop";
    backdrop.hidden = true;
    backdrop.innerHTML = `
      <div class="auth-modal" role="dialog" aria-modal="true" aria-labelledby="authModalTitle">
        <button type="button" class="auth-modal-close" id="btnCloseAuthModal" aria-label="Tutup jendela akun">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
            stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <line x1="18" y1="6" x2="6" y2="18" />
            <line x1="6" y1="6" x2="18" y2="18" />
          </svg>
        </button>

        <div class="auth-modal-header">
          <h2 class="auth-modal-title" id="authModalTitle">Masuk ke LinkGuard</h2>
          <p class="auth-modal-subtitle" id="authModalSubtitle">Simpan akun, kuota deteksi, dan status langganan Anda.</p>
        </div>

        <div class="auth-tabs" role="tablist">
          <button type="button" class="auth-tab is-active" data-auth-tab="login" role="tab" aria-selected="true">Masuk</button>
          <button type="button" class="auth-tab" data-auth-tab="register" role="tab" aria-selected="false">Daftar Akun</button>
        </div>

        <div class="auth-google-section" id="authGoogleSection">
          <div class="google-btn-mount" id="googleBtnMount"></div>
          <button type="button" class="btn-google-fallback" id="btnGoogleFallback">
            <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
              <path fill="#4285F4" d="M23.49 12.27c0-.79-.07-1.54-.2-2.27H12v4.3h6.45a5.52 5.52 0 0 1-2.39 3.62v3.01h3.87c2.26-2.08 3.56-5.15 3.56-8.66z"/>
              <path fill="#34A853" d="M12 24c3.24 0 5.95-1.07 7.93-2.91l-3.87-3.01c-1.07.72-2.45 1.15-4.06 1.15-3.12 0-5.77-2.11-6.72-4.95H1.29v3.1A12 12 0 0 0 12 24z"/>
              <path fill="#FBBC05" d="M5.28 14.28A7.2 7.2 0 0 1 4.9 12c0-.79.14-1.56.38-2.28v-3.1H1.29A12 12 0 0 0 0 12c0 1.94.46 3.77 1.29 5.38l3.99-3.1z"/>
              <path fill="#EA4335" d="M12 4.77c1.76 0 3.34.61 4.58 1.8l3.44-3.44C17.94 1.19 15.23 0 12 0A12 12 0 0 0 1.29 6.62l3.99 3.1c.95-2.84 3.6-4.95 6.72-4.95z"/>
            </svg>
            <span>Lanjutkan dengan Google</span>
          </button>
          <div class="auth-divider"><span>atau dengan email</span></div>
        </div>

        <div class="auth-form-alert" id="authFormAlert" role="alert" hidden></div>

        <form class="auth-form" id="authLoginForm" novalidate>
          <div class="auth-field">
            <label for="loginEmail">Email</label>
            <input type="email" id="loginEmail" name="email" placeholder="nama@email.com" autocomplete="email" required>
          </div>
          <div class="auth-field">
            <label for="loginPassword">Kata Sandi</label>
            <input type="password" id="loginPassword" name="password" placeholder="Masukkan kata sandi" autocomplete="current-password" required>
          </div>
          <button type="submit" class="btn-auth-submit" id="btnLoginSubmit">Masuk</button>
        </form>

        <form class="auth-form" id="authRegisterForm" novalidate hidden>
          <div class="auth-field">
            <label for="regName">Nama Lengkap</label>
            <input type="text" id="regName" name="name" placeholder="Nama Anda" autocomplete="name" required>
          </div>
          <div class="auth-field">
            <label for="regEmail">Email</label>
            <input type="email" id="regEmail" name="email" placeholder="nama@email.com" autocomplete="email" required>
          </div>
          <div class="auth-field">
            <label for="regPassword">Kata Sandi</label>
            <input type="password" id="regPassword" name="password" placeholder="Minimal 6 karakter" autocomplete="new-password" required>
          </div>
          <button type="submit" class="btn-auth-submit" id="btnRegisterSubmit">Kirim Kode OTP</button>
        </form>

        <form class="auth-form" id="authOtpForm" novalidate hidden>
          <div class="auth-otp-info" id="authOtpInfo">
            Kode OTP 6 digit telah dikirim ke email Anda.
          </div>
          <div class="auth-field">
            <label for="regOtpInput">Kode Verifikasi OTP (6 Digit)</label>
            <input type="text" id="regOtpInput" name="otp" class="auth-otp-input" inputmode="numeric"
              autocomplete="one-time-code" maxlength="6" placeholder="000000" required>
          </div>
          <button type="submit" class="btn-auth-submit" id="btnVerifyOtpSubmit">Verifikasi &amp; Daftar</button>
          <div class="auth-otp-actions">
            <button type="button" class="btn-otp-link" id="btnResendOtp" disabled>Kirim ulang OTP (60d)</button>
            <button type="button" class="btn-otp-link" id="btnChangeOtpEmail">Ubah email</button>
          </div>
        </form>
      </div>
    `;

    document.body.appendChild(backdrop);
    authModalEl = backdrop;

    const closeBtn = backdrop.querySelector("#btnCloseAuthModal");
    const loginForm = backdrop.querySelector("#authLoginForm");
    const regForm = backdrop.querySelector("#authRegisterForm");
    const otpForm = backdrop.querySelector("#authOtpForm");
    const otpInfoEl = backdrop.querySelector("#authOtpInfo");
    const otpInputEl = backdrop.querySelector("#regOtpInput");
    const btnResendOtp = backdrop.querySelector("#btnResendOtp");
    const btnChangeOtpEmail = backdrop.querySelector("#btnChangeOtpEmail");
    const alertEl = backdrop.querySelector("#authFormAlert");
    const titleEl = backdrop.querySelector("#authModalTitle");
    const tabs = backdrop.querySelectorAll("[data-auth-tab]");

    let pendingRegPayload = null;
    let otpCooldownTimer = null;

    const startOtpCooldown = (seconds = 60) => {
      clearInterval(otpCooldownTimer);
      let left = Math.max(0, Number(seconds || 60));
      if (!btnResendOtp) return;
      if (left <= 0) {
        btnResendOtp.disabled = false;
        btnResendOtp.textContent = "Kirim ulang OTP";
        return;
      }
      btnResendOtp.disabled = true;
      btnResendOtp.textContent = `Kirim ulang OTP (${left}d)`;
      otpCooldownTimer = setInterval(() => {
        left -= 1;
        if (left <= 0) {
          clearInterval(otpCooldownTimer);
          btnResendOtp.disabled = false;
          btnResendOtp.textContent = "Kirim ulang OTP";
        } else {
          btnResendOtp.textContent = `Kirim ulang OTP (${left}d)`;
        }
      }, 1000);
    };

    const setAuthAlert = (msg) => {
      if (!msg) {
        alertEl.hidden = true;
        alertEl.textContent = "";
      } else {
        alertEl.textContent = msg;
        alertEl.hidden = false;
      }
    };

    const switchTab = (mode) => {
      const isReg = mode === "register";
      tabs.forEach((t) => {
        const active = t.getAttribute("data-auth-tab") === mode;
        t.classList.toggle("is-active", active);
        t.setAttribute("aria-selected", String(active));
      });
      loginForm.hidden = isReg;
      regForm.hidden = !isReg;
      if (otpForm) otpForm.hidden = true;
      titleEl.textContent = isReg ? "Daftar Akun LinkGuard" : "Masuk ke LinkGuard";
      setAuthAlert("");
    };

    backdrop._switchTab = switchTab;
    backdrop._setAuthAlert = setAuthAlert;

    const googleMount = backdrop.querySelector("#googleBtnMount");
    const googleFallbackBtn = backdrop.querySelector("#btnGoogleFallback");

    let googleAuthConfig = null;
    let googleScriptPromise = null;

    function loadGoogleGsiScript() {
      if (window.google && window.google.accounts && window.google.accounts.id) {
        return Promise.resolve();
      }
      if (googleScriptPromise) return googleScriptPromise;
      googleScriptPromise = new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = "https://accounts.google.com/gsi/client";
        script.async = true;
        script.defer = true;
        script.onload = () => resolve();
        script.onerror = () => {
          googleScriptPromise = null;
          reject(new Error("Gagal memuat Google Sign-In."));
        };
        document.head.appendChild(script);
      });
      return googleScriptPromise;
    }

    async function handleGoogleCredential(response) {
      if (!response || !response.credential) {
        setAuthAlert("Login Google dibatalkan atau token tidak diterima.");
        return;
      }
      setAuthAlert("");
      try {
        const resp = await fetch("/api/auth/google", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({ credential: response.credential }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setAuthAlert(data.detail || "Gagal masuk dengan akun Google.");
          return;
        }
        authState = {
          authenticated: true,
          user: data.user,
          quota: data.quota,
        };
        closeAuthModal();
        renderAuthAndQuota();
        if (errorBox && !errorBox.hidden && authState.quota && (authState.quota.unlimited || authState.quota.remaining > 0)) {
          clearFeedback();
        }
        if (pendingPlanAfterAuth) {
          const planToActivate = pendingPlanAfterAuth;
          pendingPlanAfterAuth = null;
          await activatePlan(planToActivate);
        }
      } catch {
        setAuthAlert("Gagal terhubung ke server untuk login Google.");
      }
    }

    async function initGoogleButton() {
      try {
        if (!googleAuthConfig) {
          const cfgResp = await fetch("/api/auth/config", { credentials: "same-origin" });
          if (cfgResp.ok) {
            googleAuthConfig = await cfgResp.json();
          }
        }
        if (!googleAuthConfig || !googleAuthConfig.google_enabled || !googleAuthConfig.google_client_id) {
          return;
        }
        await loadGoogleGsiScript();
        if (window.google && window.google.accounts && window.google.accounts.id && googleMount) {
          window.google.accounts.id.initialize({
            client_id: googleAuthConfig.google_client_id,
            callback: handleGoogleCredential,
          });
          googleMount.innerHTML = "";
          window.google.accounts.id.renderButton(googleMount, {
            type: "standard",
            theme: "outline",
            size: "large",
            text: "continue_with",
            shape: "rectangular",
            width: 366,
            locale: "id",
          });
          if (googleFallbackBtn) googleFallbackBtn.hidden = true;
        }
      } catch {
        // Keep fallback button visible if Google script is blocked
      }
    }

    if (googleFallbackBtn) {
      googleFallbackBtn.addEventListener("click", async () => {
        setAuthAlert("");
        await initGoogleButton();
        if (!googleAuthConfig || !googleAuthConfig.google_enabled) {
          setAuthAlert(
            "Login Google belum aktif di server. Tambahkan GOOGLE_CLIENT_ID dari Google Cloud Console ke file .env lalu restart server."
          );
        } else if (window.google && window.google.accounts && window.google.accounts.id) {
          window.google.accounts.id.prompt();
        }
      });
    }

    backdrop._initGoogleButton = initGoogleButton;
    initGoogleButton();

    tabs.forEach((tab) => {
      tab.addEventListener("click", () => switchTab(tab.getAttribute("data-auth-tab")));
    });

    closeBtn.addEventListener("click", closeAuthModal);
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) closeAuthModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !backdrop.hidden) closeAuthModal();
    });

    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      setAuthAlert("");
      const email = backdrop.querySelector("#loginEmail").value.trim();
      const password = backdrop.querySelector("#loginPassword").value;
      if (!email || !password) {
        setAuthAlert("Masukkan email dan kata sandi Anda.");
        return;
      }

      const submitBtn = backdrop.querySelector("#btnLoginSubmit");
      submitBtn.disabled = true;
      submitBtn.textContent = "Memproses...";
      try {
        const resp = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({ email, password }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setAuthAlert(data.detail || "Email atau kata sandi tidak cocok.");
          return;
        }
        authState = {
          authenticated: true,
          user: data.user,
          quota: data.quota,
        };
        loginForm.reset();
        closeAuthModal();
        renderAuthAndQuota();
        if (errorBox && !errorBox.hidden && authState.quota && (authState.quota.unlimited || authState.quota.remaining > 0)) {
          clearFeedback();
        }
        if (pendingPlanAfterAuth) {
          const planToActivate = pendingPlanAfterAuth;
          pendingPlanAfterAuth = null;
          await activatePlan(planToActivate);
        }
      } catch {
        setAuthAlert("Gagal terhubung ke server. Coba lagi beberapa saat.");
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Masuk";
      }
    });

    async function requestRegistrationOtp(payload) {
      const submitBtn = backdrop.querySelector("#btnRegisterSubmit");
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Mengirim OTP...";
      }
      try {
        const resp = await fetch("/api/auth/register/request-otp", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify(payload),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setAuthAlert(data.detail || "Gagal mengirim kode OTP. Periksa kembali email Anda.");
          return false;
        }
        pendingRegPayload = payload;
        regForm.hidden = true;
        if (otpForm) otpForm.hidden = false;
        if (otpInfoEl) {
          otpInfoEl.textContent =
            data.message || `Kode OTP 6 digit telah dikirim ke ${payload.email}. Periksa kotak masuk atau folder Spam.`;
        }
        if (otpInputEl) {
          otpInputEl.value = "";
          setTimeout(() => otpInputEl.focus(), 60);
        }
        startOtpCooldown(data.cooldown_seconds || 60);
        return true;
      } catch {
        setAuthAlert("Gagal terhubung ke server. Coba lagi beberapa saat.");
        return false;
      } finally {
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = "Kirim Kode OTP";
        }
      }
    }

    regForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      setAuthAlert("");
      const name = backdrop.querySelector("#regName").value.trim();
      const email = backdrop.querySelector("#regEmail").value.trim();
      const password = backdrop.querySelector("#regPassword").value;

      if (name.length < 2) {
        setAuthAlert("Nama minimal terdiri dari 2 karakter.");
        return;
      }
      if (!email.includes("@")) {
        setAuthAlert("Masukkan alamat email yang valid.");
        return;
      }
      if (password.length < 6) {
        setAuthAlert("Kata sandi minimal terdiri dari 6 karakter.");
        return;
      }

      await requestRegistrationOtp({ name, email, password });
    });

    if (btnChangeOtpEmail) {
      btnChangeOtpEmail.addEventListener("click", () => {
        setAuthAlert("");
        if (otpForm) otpForm.hidden = true;
        regForm.hidden = false;
      });
    }

    if (btnResendOtp) {
      btnResendOtp.addEventListener("click", async () => {
        if (!pendingRegPayload) return;
        setAuthAlert("");
        await requestRegistrationOtp(pendingRegPayload);
      });
    }

    if (otpForm) {
      otpForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        setAuthAlert("");
        if (!pendingRegPayload) {
          switchTab("register");
          return;
        }
        const otpVal = (otpInputEl ? otpInputEl.value : "").replace(/\D/g, "").trim();
        if (otpVal.length !== 6) {
          setAuthAlert("Masukkan 6 digit angka kode OTP dari email Anda.");
          return;
        }

        const verifyBtn = backdrop.querySelector("#btnVerifyOtpSubmit");
        if (verifyBtn) {
          verifyBtn.disabled = true;
          verifyBtn.textContent = "Memverifikasi...";
        }
        try {
          const resp = await fetch("/api/auth/register/verify-otp", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "same-origin",
            body: JSON.stringify({ email: pendingRegPayload.email, otp: otpVal }),
          });
          const data = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            setAuthAlert(data.detail || "Kode OTP tidak valid.");
            return;
          }
          authState = {
            authenticated: true,
            user: data.user,
            quota: data.quota,
          };
          pendingRegPayload = null;
          clearInterval(otpCooldownTimer);
          regForm.reset();
          otpForm.reset();
          closeAuthModal();
          renderAuthAndQuota();
          if (errorBox && !errorBox.hidden && authState.quota && (authState.quota.unlimited || authState.quota.remaining > 0)) {
            clearFeedback();
          }
          if (pendingPlanAfterAuth) {
            const planToActivate = pendingPlanAfterAuth;
            pendingPlanAfterAuth = null;
            await activatePlan(planToActivate);
          }
        } catch {
          setAuthAlert("Gagal terhubung ke server. Coba lagi beberapa saat.");
        } finally {
          if (verifyBtn) {
            verifyBtn.disabled = false;
            verifyBtn.textContent = "Verifikasi & Daftar";
          }
        }
      });
    }

    return backdrop;
  }

  function openAuthModal(mode = "login", subtitleText = "") {
    const modal = ensureAuthModal();
    modal._switchTab(mode);
    const subEl = modal.querySelector("#authModalSubtitle");
    if (subEl) {
      subEl.textContent =
        subtitleText || "Simpan akun, kuota deteksi, dan status langganan Anda.";
    }
    modal.hidden = false;
    document.body.style.overflow = "hidden";
    const firstInput = modal.querySelector(mode === "register" ? "#regName" : "#loginEmail");
    if (firstInput) setTimeout(() => firstInput.focus(), 60);
  }

  function closeAuthModal() {
    if (!authModalEl) return;
    authModalEl.hidden = true;
    document.body.style.overflow = "";
  }

  async function handleLogout() {
    try {
      const resp = await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "same-origin",
      });
      const data = await resp.json().catch(() => ({}));
      authState = {
        authenticated: false,
        user: null,
        quota: data.quota || {
          plan: "free",
          plan_name: "Gratis",
          limit: 2,
          used: 0,
          remaining: 2,
          unlimited: false,
          is_guest: true,
        },
      };
      renderAuthAndQuota();
      showPricingFeedback("Anda berhasil keluar dari akun.", "info");
    } catch {
      // ignore
    }
  }

  function showPricingFeedback(message, tone = "success", verifyOrderId = null) {
    if (!pricingFeedback) return;
    pricingFeedback.textContent = "";
    const msgSpan = document.createElement("span");
    msgSpan.textContent = message;
    pricingFeedback.appendChild(msgSpan);

    if (verifyOrderId) {
      const verifyBtn = document.createElement("button");
      verifyBtn.type = "button";
      verifyBtn.className = "btn-verify-payment";
      verifyBtn.textContent = "Cek Status Pembayaran";
      verifyBtn.addEventListener("click", () => verifyMidtransOrder(verifyOrderId));
      pricingFeedback.appendChild(verifyBtn);
    }

    pricingFeedback.className = `pricing-feedback is-${tone}`;
    pricingFeedback.hidden = false;
  }

  let snapScriptPromise = null;

  function loadMidtransSnap(snapJsUrl, clientKey) {
    if (window.snap && typeof window.snap.pay === "function") {
      return Promise.resolve();
    }
    if (snapScriptPromise) return snapScriptPromise;

    snapScriptPromise = new Promise((resolve, reject) => {
      const existing = document.querySelector("script[data-midtrans-snap]");
      if (existing) {
        existing.addEventListener("load", () => resolve(), { once: true });
        existing.addEventListener("error", () => reject(new Error("Gagal memuat Midtrans Snap.")), { once: true });
        return;
      }

      const script = document.createElement("script");
      script.src = snapJsUrl;
      script.setAttribute("data-client-key", clientKey);
      script.setAttribute("data-midtrans-snap", "true");
      script.async = true;
      script.onload = () => resolve();
      script.onerror = () => {
        snapScriptPromise = null;
        reject(new Error("Gagal memuat skrip pembayaran Midtrans Snap."));
      };
      document.head.appendChild(script);
    });

    return snapScriptPromise;
  }

  async function verifyMidtransOrder(orderId) {
    showPricingFeedback("Memverifikasi status pembayaran ke Midtrans...", "info");
    try {
      const resp = await fetch("/api/payment/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ order_id: orderId }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        showPricingFeedback(data.detail || "Gagal memverifikasi status pembayaran.", "error", orderId);
        return;
      }

      if (data.status === "paid") {
        authState = {
          authenticated: true,
          user: data.user,
          quota: data.quota,
        };
        renderAuthAndQuota();
        showPricingFeedback(data.message || "Pembayaran berhasil dan paket langganan kini aktif!", "success");
      } else if (data.status === "pending") {
        showPricingFeedback(
          data.message || "Pembayaran masih berstatus pending. Selesaikan pembayaran di Midtrans lalu cek kembali.",
          "info",
          orderId
        );
      } else {
        showPricingFeedback(data.message || "Pembayaran tidak berhasil atau dibatalkan.", "error");
        renderAuthAndQuota();
      }
    } catch {
      showPricingFeedback("Gagal terhubung ke server untuk verifikasi pembayaran.", "error", orderId);
    }
  }

  async function activatePlan(planId) {
    if (!authState.authenticated) {
      pendingPlanAfterAuth = planId;
      openAuthModal(
        "login",
        `Masuk atau daftar akun terlebih dahulu untuk membeli paket ${PLAN_LABELS[planId] || planId}.`
      );
      return;
    }

    const btn = document.querySelector(`[data-select-plan="${planId}"]`);
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Menyiapkan pembayaran...";
    }

    try {
      const resp = await fetch("/api/payment/create", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ plan: planId }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        showPricingFeedback(data.detail || "Gagal membuat transaksi Midtrans.", "error");
        renderAuthAndQuota();
        return;
      }

      const { order_id: orderId, snap_token: snapToken, redirect_url: redirectUrl, client_key: clientKey, snap_js_url: snapJsUrl } = data;

      try {
        await loadMidtransSnap(snapJsUrl, clientKey);
      } catch {
        // Fallback to Midtrans hosted payment page if Snap popup script is blocked
        if (redirectUrl) {
          window.open(redirectUrl, "_blank", "noopener,noreferrer");
          showPricingFeedback(
            `Halaman pembayaran Midtrans dibuka di tab baru (Order: ${orderId}). Setelah selesai membayar, klik tombol verifikasi.`,
            "info",
            orderId
          );
          renderAuthAndQuota();
          return;
        }
        throw new Error("Midtrans Snap tidak dapat dimuat.");
      }

      renderAuthAndQuota();

      window.snap.pay(snapToken, {
        onSuccess: async () => {
          await verifyMidtransOrder(orderId);
        },
        onPending: () => {
          showPricingFeedback(
            `Menunggu pembayaran selesai (Order: ${orderId}). Setelah melunasi di Midtrans Sandbox Simulator, klik tombol verifikasi.`,
            "info",
            orderId
          );
        },
        onError: () => {
          showPricingFeedback("Pembayaran gagal diproses oleh Midtrans. Silakan coba lagi.", "error");
        },
        onClose: () => {
          showPricingFeedback(
            `Jendela pembayaran ditutup. Jika Anda sudah membayar (Order: ${orderId}), klik tombol di samping untuk cek status.`,
            "info",
            orderId
          );
        },
      });
    } catch (err) {
      showPricingFeedback(
        (err && err.message) || "Gagal terhubung ke server pembayaran. Silakan coba lagi.",
        "error"
      );
      renderAuthAndQuota();
    }
  }

  if (btnOpenAuth) {
    btnOpenAuth.addEventListener("click", () => {
      pendingPlanAfterAuth = null;
      openAuthModal("login");
    });
  }

  if (btnPricingAuth) {
    btnPricingAuth.addEventListener("click", () => {
      pendingPlanAfterAuth = null;
      openAuthModal("login");
    });
  }

  if (btnErrorLogin) {
    btnErrorLogin.addEventListener("click", () => {
      pendingPlanAfterAuth = null;
      openAuthModal("login");
    });
  }

  if (btnLogout) {
    btnLogout.addEventListener("click", handleLogout);
  }

  document.querySelectorAll("[data-select-plan]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const planId = btn.getAttribute("data-select-plan");
      if (planId) activatePlan(planId);
    });
  });

  fetchAuthState();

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
      // Modus Penipuan & Tentang Kami intro
      { container: ".page-intro-band", items: [".section-header-left", ".section-header-center"], stepMs: 0 },
      { container: ".url-guide-sample", items: [".ug-part"], stepMs: 75 },
      { container: ".url-guide-banner", items: [".url-guide-takeaway"], stepMs: 0 },
      { container: ".section-modus-list", items: [".section-header-left"], stepMs: 0 },
      { container: ".modus-ledger", items: [".modus-row"], stepMs: 90 },
      // Langganan (/langganan)
      { container: ".pricing-intro-band", items: [".pricing-status-bar"], stepMs: 80 },
      { container: ".pricing-grid", items: [".pricing-card"], stepMs: 90 },
      { container: ".section-pricing", items: [".pricing-free-note"], stepMs: 0 },
      // Tentang Kami (/tentang-kami)
      { container: ".section-about-pillars", items: [".section-header-left"], stepMs: 0 },
      { container: ".about-grid", items: [".about-card"], stepMs: 90 },
      { container: "#tim-kami", items: [".team-header"], stepMs: 0 },
      { container: ".team-cards-grid", items: [".team-hanger"], stepMs: 90 },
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

  // Interactive 3D flip for team lanyard cards on /tentang-kami
  document.querySelectorAll(".team-card").forEach((card) => {
    card.addEventListener("click", () => {
      const flipped = card.classList.toggle("is-flipped");
      card.setAttribute("aria-pressed", String(flipped));
    });
  });

  initScrollReveal();

});
