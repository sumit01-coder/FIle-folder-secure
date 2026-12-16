(function () {
  "use strict";

  const REPO = "sumit01-coder/FIle-folder-secure";

  // 1. Screenshot switcher tabs + full-view lightbox
  const stageImg = document.getElementById("stage-image");
  const stageCaption = document.getElementById("stage-caption");
  const stageViewport = document.getElementById("stage-viewport");
  const zoomBtn = document.getElementById("btn-stage-zoom");
  const lightbox = document.getElementById("screenshot-lightbox");
  const lightboxImg = document.getElementById("lightbox-image");
  const lightboxTitle = document.getElementById("lightbox-title");
  const lightboxClose = document.getElementById("btn-lightbox-close");

  function openLightbox() {
    if (!lightbox || !lightboxImg || !stageImg) return;
    lightboxImg.src = stageImg.src;
    lightboxImg.alt = stageImg.alt;
    if (lightboxTitle) {
      lightboxTitle.textContent = stageCaption ? stageCaption.textContent : stageImg.alt;
    }
    lightbox.hidden = false;
    if (lightboxClose) lightboxClose.focus();
  }

  function closeLightbox() {
    if (lightbox) lightbox.hidden = true;
  }

  if (stageViewport) {
    stageViewport.addEventListener("click", openLightbox);
  }
  if (zoomBtn) {
    zoomBtn.addEventListener("click", openLightbox);
  }
  if (lightboxClose) {
    lightboxClose.addEventListener("click", closeLightbox);
  }
  if (lightbox) {
    lightbox.addEventListener("click", (ev) => {
      if (ev.target === lightbox) closeLightbox();
    });
  }
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && lightbox && !lightbox.hidden) closeLightbox();
  });

  document.querySelectorAll(".view-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".view-tab").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      if (stageImg) {
        stageImg.src = btn.getAttribute("data-img") || "assets/gui-workspace-light.png";
        stageImg.alt = `SecureLocker ${btn.textContent.trim()}`;
      }
      if (stageCaption) {
        stageCaption.textContent = btn.getAttribute("data-caption") || "";
      }
    });
  });

  // 2. Workspace role switcher ("How it helps your daily workspace")
  const WS_ROLES = {
    dev: {
      label: "What stays safe",
      title: "Source repositories, <code>.env</code> secrets, API keys &amp; local <code>.git</code> history",
      desc: "Seal active client repos when stepping away from a shared workstation or laptop without stripping read-only Git pack files or hidden config files. Use <code>.lockerignore</code> to keep heavy <code>build/</code> or <code>node_modules/</code> caches out of the vault.",
      checks: [
        "100% tag &amp; SHA-256 self-verification before clearing source code",
        "<code>dont_write_bytecode</code> &amp; AppData runtime avoid workspace clutter",
        "Remove unlocked folders from the Vaults list anytime without deleting files",
      ],
    },
    client: {
      label: "What stays safe",
      title: "Contracts, raw video assets, design deliverables &amp; invoices",
      desc: "Each project folder or standalone file (PDF, MP4, DOCX, ZIP) keeps its own clean name inside All Vaults and Right Inspector—never collapsing separate deliverables into one generic archive.",
      checks: [
        "Lock individual files (<code>contract.pdf.vlslock</code>) or entire deliverable folders",
        "NTFS Delete-Guard prevents accidental deletion during tight client deadlines",
        "15-day encrypted snapshots + deleted-file tracker restore removed assets selectively",
      ],
    },
    personal: {
      label: "What stays safe",
      title: "Tax filings, identity scans, medical PDFs &amp; private media on shared PCs",
      desc: "Locking SecureLocker with a 4/6-digit DPAPI Application PIN stops anyone using your Windows session from opening vaults, inspecting backup filenames, or uninstalling protection.",
      checks: [
        "Requires both 12+ char passphrase and live 30s Google Authenticator code",
        "Anti-replay TOTP + 5-attempt lockout stop shoulder-surfed or guessed codes",
        "Offline <code>SLK-REC-...</code> Recovery Key restores access if you replace your phone or PC",
      ],
    },
  };

  const wsRolePanel = document.getElementById("ws-role-panel");
  document.querySelectorAll(".ws-role-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".ws-role-tab").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      const info = WS_ROLES[btn.getAttribute("data-role") || "dev"];
      if (info && wsRolePanel) {
        const listHtml = info.checks.map((item) => `<li>${item}</li>`).join("");
        wsRolePanel.innerHTML =
          `<div class="ws-role-col">` +
          `<span class="ws-col-label">${info.label}</span>` +
          `<h4>${info.title}</h4>` +
          `<p>${info.desc}</p>` +
          `</div>` +
          `<ul class="ws-role-checks">${listHtml}</ul>`;
      }
    });
  });

  // 3. VLSVLT01 interactive wire-format inspector
  const SEG_INFO = {
    magic: {
      title: 'Magic Header — <code>b"VLSVLT01"</code> (Bytes 0..7)',
      body: "Identifies container version before parsing header length. Any mismatch fails closed immediately with <code>TamperError</code>.",
    },
    hdrlen: {
      title: "Header Length — Big-endian <code>uint32</code> (Bytes 8..11)",
      body: "Bounded strictly to <code>&le; 1 MiB</code> (<code>MAX_HEADER_BYTES</code>) so malformed files cannot force unbounded memory allocation.",
    },
    header: {
      title: "JSON Header — Non-Secret Metadata Only",
      body: "Stores KDF parameters (<code>Scrypt N=131072</code>, 32B salt), <code>chunk_count</code>, <code>manifest_sha256</code>, and <code>recovery_wrap</code>. Zero internal filenames or secret keys appear here.",
    },
    nonce: {
      title: "Per-Chunk 96-Bit Random Nonce + Ciphertext Length",
      body: "Fresh <code>os.urandom(12)</code> nonce per 4 MiB chunk paired with chunk length framing (validated against chunk size limits).",
    },
    ct: {
      title: "Authenticated Ciphertext — <code>AES-256-GCM</code> + AAD Chaining",
      body: 'Encrypted with DEK and bound to <code>AAD = SHA256(header_bytes) || pack("&gt;IB", chunk_index, is_last)</code>, defeating chunk reordering, splicing, or truncation attacks.',
    },
  };

  const wireDetailBox = document.getElementById("wire-detail-box");
  document.querySelectorAll(".wire-seg").forEach((segBtn) => {
    segBtn.addEventListener("click", () => {
      document.querySelectorAll(".wire-seg").forEach((s) => s.classList.remove("active"));
      segBtn.classList.add("active");
      const key = segBtn.getAttribute("data-seg");
      const info = SEG_INFO[key];
      if (info && wireDetailBox) {
        wireDetailBox.innerHTML = `<h4>${info.title}</h4><p>${info.body}</p>`;
      }
    });
  });

  // 3. CLI / Source / Upgrade tabs + Copy button
  const codeBlocks = {
    cli: document.getElementById("code-cli"),
    source: document.getElementById("code-source"),
    upgrade: document.getElementById("code-upgrade"),
  };
  let activeCodeKey = "cli";
  const copyBtn = document.getElementById("btn-copy-code");

  document.querySelectorAll(".term-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.getAttribute("data-tab") || "cli";
      activeCodeKey = target;
      document.querySelectorAll(".term-tab").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      Object.entries(codeBlocks).forEach(([k, pre]) => {
        if (pre) pre.hidden = k !== target;
      });
    });
  });

  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      const pre = codeBlocks[activeCodeKey];
      const text = pre ? pre.innerText : "";
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        copyBtn.textContent = "Copied!";
        setTimeout(() => {
          copyBtn.textContent = "Copy snippet";
        }, 1600);
      } catch (_) {
        copyBtn.textContent = "Select manually";
      }
    });
  }

  // 4. Hydrate live GitHub Release metadata (graceful fallback if offline/rate-limited)
  function formatMB(bytes) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function hydrateLatestRelease() {
    try {
      const res = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, {
        headers: { Accept: "application/vnd.github+json" },
      });
      if (!res.ok) return;
      const rel = await res.json();
      const tag = rel.tag_name || "v1.0.6";
      const navBadge = document.getElementById("nav-version-badge");
      const relTag = document.getElementById("rel-latest-tag");
      const relVerInline = document.getElementById("rel-ver-inline");
      const relDate = document.getElementById("rel-latest-date");
      const relLink = document.getElementById("link-release-tag");

      if (navBadge) navBadge.textContent = tag;
      if (relTag) relTag.textContent = tag;
      if (relVerInline) relVerInline.textContent = tag;
      if (rel.published_at && relDate) {
        const dt = new Date(rel.published_at);
        relDate.textContent = `Published ${dt.toLocaleDateString("en-US", {
          year: "numeric",
          month: "short",
          day: "numeric",
        })}`;
      }
      if (rel.html_url && relLink) {
        relLink.href = rel.html_url;
      }

      const assets = Array.isArray(rel.assets) ? rel.assets : [];
      const setupAsset = assets.find((a) => a.name && a.name.endsWith(".exe"));
      const zipAsset = assets.find((a) => a.name && a.name.endsWith(".zip"));
      const manifestAsset = assets.find((a) => a.name === "update-manifest.json");

      const btnInst = document.getElementById("btn-download-installer");
      const btnZip = document.getElementById("btn-download-zip");
      const instSize = document.getElementById("installer-size");
      const zipSize = document.getElementById("zip-size");

      if (setupAsset && btnInst && instSize) {
        btnInst.href = setupAsset.browser_download_url;
        instSize.textContent = `${setupAsset.name} (${formatMB(setupAsset.size)})`;
      }
      if (zipAsset && btnZip && zipSize) {
        btnZip.href = zipAsset.browser_download_url;
        zipSize.textContent = `${zipAsset.name} (${formatMB(zipAsset.size)})`;
      }

      if (manifestAsset && manifestAsset.browser_download_url) {
        const mRes = await fetch(manifestAsset.browser_download_url);
        if (mRes.ok) {
          const manifest = await mRes.json();
          const shaEl = document.getElementById("manifest-sha");
          if (shaEl && manifest.sha256) {
            shaEl.textContent = manifest.sha256;
          }
          const sigBadge = document.getElementById("signing-status-badge");
          const sigText = document.getElementById("signing-status-text");
          const verifyCmd = document.getElementById("trust-verify-cmd");
          if (verifyCmd && setupAsset && setupAsset.name) {
            verifyCmd.textContent = manifest.authenticode_signed
              ? `Get-AuthenticodeSignature .\\${setupAsset.name}`
              : `Get-FileHash .\\${setupAsset.name} -Algorithm SHA256`;
          }
          if (sigBadge && sigText && manifest.authenticode_signed) {
            sigBadge.className = "badge new";
            sigBadge.textContent = "AUTHENTICODE DIGITALLY SIGNED";
            sigText.textContent = `Signed release (${manifest.publisher || "Verified Publisher"}). Confirm digital signature status in PowerShell before running:`;
          }
          const hlList = document.getElementById("live-highlights-list");
          if (hlList && Array.isArray(manifest.highlights) && manifest.highlights.length > 0) {
            hlList.innerHTML = manifest.highlights
              .map((item) => {
                const cat = String(item.category || "Update");
                const cls = cat.toLowerCase();
                const badgeCls =
                  cls === "new"
                    ? "new"
                    : cls === "improved"
                    ? "improved"
                    : cls === "security"
                    ? "security"
                    : "fixed";
                return `<li><span class="badge ${badgeCls}">${escapeHtml(cat.toUpperCase())}</span> ${escapeHtml(item.text || "")}</li>`;
              })
              .join("");
          }
        }
      }
    } catch (_) {
      // Static v1.0.6 fallback values already rendered cleanly
    }
  }

  hydrateLatestRelease();
})();
