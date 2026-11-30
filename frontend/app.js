"use strict";

const state = {
  user: null,
  activeView: "dashboard",
  loanStatusFilter: "all",
  books: [],
  categories: [],
  members: [],
  loans: [],
  staff: [],
  pendingRequests: 0,
};

const VIEW_TITLES = {
  dashboard: "Overview",
  catalog: "Book Catalog",
  circulation: "Circulation",
  members: "Members",
  "my-loans": "My Loans and Fines",
  staff: "Staff Accounts",
};

function byId(id) {
  return document.getElementById(id);
}

function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function setLoading(isLoading) {
  state.pendingRequests += isLoading ? 1 : -1;
  if (state.pendingRequests < 0) state.pendingRequests = 0;
  const pill = byId("loading-indicator");
  if (pill) {
    pill.hidden = state.pendingRequests === 0;
  }
}

function showToast(message, type = "success") {
  const region = byId("toast-region");
  if (!region) return;
  const item = document.createElement("div");
  item.className = `toast toast-${type}`;
  item.textContent = message;
  region.appendChild(item);
  setTimeout(() => {
    item.remove();
  }, 4000);
}

function showInlineError(elementId, message) {
  const el = byId(elementId);
  if (!el) return;
  if (!message) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  el.textContent = message;
  el.hidden = false;
}

async function apiRequest(url, options = {}) {
  setLoading(true);
  try {
    const config = {
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    };
    const response = await fetch(url, config);
    let data = {};
    const text = await response.text();
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = {};
      }
    }

    if (!response.ok) {
      if (response.status === 401 && state.user) {
        state.user = null;
        await initAuthScreen();
      }
      let detail = data.detail || `Request failed (${response.status}).`;
      if (Array.isArray(detail)) {
        detail = detail.map((item) => item.msg || "Invalid input").join(" ");
      }
      throw new Error(detail);
    }
    return data;
  } finally {
    setLoading(false);
  }
}

function isStaffRole(role) {
  return role === "admin" || role === "librarian";
}

function applyRoleVisibility(role) {
  document.querySelectorAll("[data-roles]").forEach((el) => {
    const allowed = el.getAttribute("data-roles").split(",");
    el.hidden = !allowed.includes(role);
  });
}

async function initAuthScreen() {
  byId("app-shell").hidden = true;
  byId("auth-shell").hidden = false;
  showInlineError("auth-error-banner", "");

  try {
    const status = await apiRequest("/api/auth/status", { method: "GET" });
    const setupForm = byId("form-setup-admin");
    const tabsContainer = byId("auth-tabs-container");
    const subtitle = byId("auth-subtitle");

    if (status.needs_initial_setup) {
      setupForm.hidden = false;
      tabsContainer.hidden = true;
      byId("setup-token-group").hidden = !status.requires_setup_token;
      subtitle.textContent = "Complete initial administrator setup to start using the system.";
    } else {
      setupForm.hidden = true;
      tabsContainer.hidden = false;
      subtitle.textContent = "Sign in to access catalog, circulation, and member records.";
      switchAuthTab("login");
    }
  } catch (err) {
    showInlineError("auth-error-banner", err.message);
  }
}

function switchAuthTab(mode) {
  showInlineError("auth-error-banner", "");
  const isLogin = mode === "login";
  byId("tab-login").classList.toggle("active", isLogin);
  byId("tab-register").classList.toggle("active", !isLogin);
  byId("tab-login").setAttribute("aria-selected", String(isLogin));
  byId("tab-register").setAttribute("aria-selected", String(!isLogin));
  byId("form-login").hidden = !isLogin;
  byId("form-register").hidden = isLogin;
}

function enterApp(user) {
  state.user = user;
  byId("auth-shell").hidden = true;
  byId("app-shell").hidden = false;

  byId("sidebar-role-label").textContent = user.role;
  byId("current-user-name").textContent = user.full_name;
  byId("current-user-meta").textContent = user.member_code
    ? `${user.email} (${user.member_code})`
    : user.email;

  applyRoleVisibility(user.role);
  const defaultView = isStaffRole(user.role) ? "dashboard" : "catalog";
  switchView(defaultView);
}

async function switchView(viewId) {
  if (!state.user) return;
  const role = state.user.role;
  if (!isStaffRole(role) && !["catalog", "my-loans"].includes(viewId)) {
    viewId = "catalog";
  }
  if (role !== "admin" && viewId === "staff") {
    viewId = "dashboard";
  }

  state.activeView = viewId;
  const titleEl = byId("page-title");
  titleEl.textContent = VIEW_TITLES[viewId] || "Library System";
  document.title = `${titleEl.textContent} | Library Management System`;

  document.querySelectorAll(".view-section").forEach((section) => {
    section.hidden = section.id !== `view-${viewId}`;
  });
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    const active = btn.getAttribute("data-view") === viewId;
    btn.classList.toggle("active", active);
    if (active) {
      btn.setAttribute("aria-current", "page");
    } else {
      btn.removeAttribute("aria-current");
    }
  });

  closeMobileSidebar();

  if (viewId === "dashboard") await loadDashboard();
  if (viewId === "catalog") await loadCatalog();
  if (viewId === "circulation") await loadLoans();
  if (viewId === "members") await loadMembers();
  if (viewId === "my-loans") await loadMyLoans();
  if (viewId === "staff") await loadStaff();
}

async function loadDashboard() {
  try {
    const data = await apiRequest("/api/dashboard", { method: "GET" });
    const stats = data.stats;
    byId("stat-titles").textContent = String(stats.total_titles);
    byId("stat-copies-note").textContent = `${stats.total_copies} total copies`;
    byId("stat-available").textContent = String(stats.available_copies);
    byId("stat-active-loans").textContent = String(stats.active_loans);
    byId("stat-overdue-note").textContent = `${stats.overdue_loans} overdue`;
    byId("stat-members").textContent = String(stats.total_members);
    byId("stat-fines-note").textContent = `$${stats.accrued_active_fines.toFixed(2)} active fines`;

    const recentBody = byId("recent-loans-tbody");
    if (!data.recent_loans.length) {
      recentBody.innerHTML = '<tr><td colspan="5" class="empty-cell">No circulation records yet.</td></tr>';
    } else {
      recentBody.innerHTML = data.recent_loans
        .map((loan) => {
          const badge = renderLoanStatusBadge(loan);
          return `
            <tr>
              <td data-label="Loan ID"><span class="cell-primary">${escapeHtml(loan.loan_code)}</span></td>
              <td data-label="Book">${escapeHtml(loan.book_title)}</td>
              <td data-label="Member">${escapeHtml(loan.member_name)}</td>
              <td data-label="Due Date">${escapeHtml(loan.due_date)}</td>
              <td data-label="Status">${badge}</td>
            </tr>
          `;
        })
        .join("");
    }

    const catEl = byId("category-breakdown");
    if (!data.categories.length) {
      catEl.innerHTML = '<p class="cell-secondary">No catalog categories yet.</p>';
    } else {
      catEl.innerHTML = data.categories
        .map(
          (c) => `
          <div class="category-item">
            <div>
              <div class="cell-primary">${escapeHtml(c.category)}</div>
              <div class="cell-secondary">${c.titles} titles</div>
            </div>
            <span class="badge badge-info">${c.available_copies} / ${c.total_copies} available</span>
          </div>
        `
        )
        .join("");
    }
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadCatalog() {
  try {
    const q = byId("catalog-search").value.trim();
    const category = byId("catalog-category").value;
    const availability = byId("catalog-availability").value;
    const sort = byId("catalog-sort").value;

    const params = new URLSearchParams({ q, category, availability, sort });
    const data = await apiRequest(`/api/books?${params.toString()}`, { method: "GET" });
    state.books = data.books || [];
    state.categories = data.categories || [];

    const catSelect = byId("catalog-category");
    const prevValue = catSelect.value;
    catSelect.innerHTML = '<option value="">All Categories</option>' +
      state.categories
        .map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`)
        .join("");
    if (state.categories.includes(prevValue)) {
      catSelect.value = prevValue;
    }

    const isStaff = state.user && isStaffRole(state.user.role);
    const tbody = byId("catalog-tbody");
    if (!state.books.length) {
      const colSpan = isStaff ? 6 : 5;
      tbody.innerHTML = `<tr><td colspan="${colSpan}" class="empty-cell">No books match your current search or filter criteria.</td></tr>`;
      return;
    }

    tbody.innerHTML = state.books
      .map((book) => {
        const badgeClass = book.available_copies > 0 ? "badge-success" : "badge-danger";
        const badgeText = book.available_copies > 0
          ? `${book.available_copies} of ${book.total_copies} available`
          : `0 of ${book.total_copies} available`;
        const actionsCell = isStaff
          ? `
            <td data-label="Actions">
              <div class="row-actions">
                <button type="button" class="btn btn-secondary btn-sm btn-edit-book" data-book-id="${book.id}">Edit</button>
                <button type="button" class="btn btn-danger btn-sm btn-delete-book" data-book-id="${book.id}">Delete</button>
              </div>
            </td>
          `
          : "";
        return `
          <tr>
            <td data-label="Title">
              <div class="cell-primary">${escapeHtml(book.title)}</div>
              <div class="cell-secondary">${escapeHtml(book.author)}</div>
            </td>
            <td data-label="ISBN">${escapeHtml(book.isbn)}</td>
            <td data-label="Category">${escapeHtml(book.category)}</td>
            <td data-label="Year">${book.published_year ? escapeHtml(book.published_year) : "-"}</td>
            <td data-label="Availability"><span class="badge ${badgeClass}">${escapeHtml(badgeText)}</span></td>
            ${actionsCell}
          </tr>
        `;
      })
      .join("");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadLoans() {
  try {
    const q = byId("loan-search-input").value.trim();
    const params = new URLSearchParams({ status: state.loanStatusFilter, q });
    const data = await apiRequest(`/api/loans?${params.toString()}`, { method: "GET" });
    state.loans = data.loans || [];

    const tbody = byId("loans-tbody");
    if (!state.loans.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No circulation records found for this filter.</td></tr>';
      return;
    }

    tbody.innerHTML = state.loans
      .map((loan) => {
        const fineText = loan.fine_amount > 0 ? `$${loan.fine_amount.toFixed(2)} (${loan.overdue_days}d)` : "$0.00";
        const actionBtn = loan.status === "ACTIVE"
          ? `<button type="button" class="btn btn-primary btn-sm btn-return-loan" data-loan-id="${loan.id}">Return</button>`
          : `<span class="cell-secondary">Returned ${escapeHtml(loan.return_date || "")}</span>`;
        return `
          <tr>
            <td data-label="Loan ID"><span class="cell-primary">${escapeHtml(loan.loan_code)}</span></td>
            <td data-label="Book">
              <div class="cell-primary">${escapeHtml(loan.book_title)}</div>
              <div class="cell-secondary">${escapeHtml(loan.book_isbn)}</div>
            </td>
            <td data-label="Member">
              <div class="cell-primary">${escapeHtml(loan.member_name)}</div>
              <div class="cell-secondary">${escapeHtml(loan.member_code)}</div>
            </td>
            <td data-label="Dates">
              <div>Issued: ${escapeHtml(loan.issue_date)}</div>
              <div class="cell-secondary">Due: ${escapeHtml(loan.due_date)}</div>
            </td>
            <td data-label="Status">${renderLoanStatusBadge(loan)}</td>
            <td data-label="Fine">${escapeHtml(fineText)}</td>
            <td data-label="Action">${actionBtn}</td>
          </tr>
        `;
      })
      .join("");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadMembers() {
  try {
    const q = byId("member-search-input").value.trim();
    const statusFilter = byId("member-status-filter").value;
    const params = new URLSearchParams({ q, status: statusFilter });
    const data = await apiRequest(`/api/members?${params.toString()}`, { method: "GET" });
    state.members = data.members || [];

    const tbody = byId("members-tbody");
    if (!state.members.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">No library members match your search criteria.</td></tr>';
      return;
    }

    tbody.innerHTML = state.members
      .map((member) => {
        const badgeClass = member.status === "Active" ? "badge-success" : "badge-warning";
        return `
          <tr>
            <td data-label="Code"><span class="cell-primary">${escapeHtml(member.member_code)}</span></td>
            <td data-label="Member">
              <div class="cell-primary">${escapeHtml(member.full_name)}</div>
              <div class="cell-secondary">${escapeHtml(member.email)}</div>
            </td>
            <td data-label="Phone">${escapeHtml(member.phone || "-")}</td>
            <td data-label="Loans">${member.active_loans} active (${member.total_loans} total)</td>
            <td data-label="Status"><span class="badge ${badgeClass}">${escapeHtml(member.status)}</span></td>
            <td data-label="Actions">
              <div class="row-actions">
                <button type="button" class="btn btn-secondary btn-sm btn-edit-member" data-member-id="${member.id}">Edit</button>
                <button type="button" class="btn btn-danger btn-sm btn-delete-member" data-member-id="${member.id}">Delete</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadMyLoans() {
  try {
    const data = await apiRequest("/api/my/loans", { method: "GET" });
    const summary = data.summary || {};
    byId("my-active-count").textContent = String(summary.active_count || 0);
    byId("my-overdue-count").textContent = String(summary.overdue_count || 0);
    byId("my-active-fines").textContent = `$${(summary.accrued_active_fines || 0).toFixed(2)}`;
    byId("my-historical-fines").textContent = `$${(summary.historical_fines || 0).toFixed(2)} returned fine total`;

    const loans = data.loans || [];
    const tbody = byId("my-loans-tbody");
    if (!loans.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">You have no borrowing records yet.</td></tr>';
      return;
    }

    tbody.innerHTML = loans
      .map((loan) => {
        const fineText = loan.fine_amount > 0 ? `$${loan.fine_amount.toFixed(2)} (${loan.overdue_days}d)` : "$0.00";
        return `
          <tr>
            <td data-label="Loan ID"><span class="cell-primary">${escapeHtml(loan.loan_code)}</span></td>
            <td data-label="Book">${escapeHtml(loan.book_title)}</td>
            <td data-label="Issue Date">${escapeHtml(loan.issue_date)}</td>
            <td data-label="Due Date">${escapeHtml(loan.due_date)}</td>
            <td data-label="Return Date">${escapeHtml(loan.return_date || "-")}</td>
            <td data-label="Status">${renderLoanStatusBadge(loan)}</td>
            <td data-label="Fine">${escapeHtml(fineText)}</td>
          </tr>
        `;
      })
      .join("");
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function loadStaff() {
  try {
    const data = await apiRequest("/api/staff", { method: "GET" });
    state.staff = data.staff || [];
    const tbody = byId("staff-tbody");
    if (!state.staff.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No staff accounts found.</td></tr>';
      return;
    }
    tbody.innerHTML = state.staff
      .map(
        (u) => `
        <tr>
          <td data-label="Name"><span class="cell-primary">${escapeHtml(u.full_name)}</span></td>
          <td data-label="Email">${escapeHtml(u.email)}</td>
          <td data-label="Role"><span class="badge badge-info">${escapeHtml(u.role)}</span></td>
          <td data-label="Status"><span class="badge ${u.is_active ? "badge-success" : "badge-danger"}">${u.is_active ? "Active" : "Inactive"}</span></td>
          <td data-label="Created">${escapeHtml((u.created_at || "").slice(0, 10))}</td>
        </tr>
      `
      )
      .join("");
  } catch (err) {
    showToast(err.message, "error");
  }
}

function renderLoanStatusBadge(loan) {
  if (loan.status === "RETURNED") {
    return '<span class="badge badge-success">Returned</span>';
  }
  if (loan.is_overdue) {
    return `<span class="badge badge-danger">Overdue (${loan.overdue_days}d)</span>`;
  }
  return '<span class="badge badge-info">Active</span>';
}

function openBookDialog(book = null) {
  showInlineError("book-form-error", "");
  byId("form-book").reset();
  if (book) {
    byId("dialog-book-title").textContent = "Edit Book";
    byId("book-submit-btn").textContent = "Update Book";
    byId("book-edit-id").value = String(book.id);
    byId("book-title").value = book.title;
    byId("book-author").value = book.author;
    byId("book-isbn").value = book.isbn;
    byId("book-category").value = book.category;
    byId("book-year").value = book.published_year ? String(book.published_year) : "";
    byId("book-copies").value = String(book.total_copies);
  } else {
    byId("dialog-book-title").textContent = "Add Book";
    byId("book-submit-btn").textContent = "Save Book";
    byId("book-edit-id").value = "";
    byId("book-copies").value = "1";
  }
  byId("dialog-book").showModal();
}

function openMemberDialog(member = null) {
  showInlineError("member-form-error", "");
  byId("form-member").reset();
  if (member) {
    byId("dialog-member-title").textContent = "Edit Member";
    byId("member-submit-btn").textContent = "Update Member";
    byId("member-edit-id").value = String(member.id);
    byId("member-name").value = member.full_name;
    byId("member-email").value = member.email;
    byId("member-phone").value = member.phone || "";
    byId("member-status").value = member.status;
  } else {
    byId("dialog-member-title").textContent = "Register Member";
    byId("member-submit-btn").textContent = "Save Member";
    byId("member-edit-id").value = "";
    byId("member-status").value = "Active";
  }
  byId("dialog-member").showModal();
}

async function openIssueDialog() {
  showInlineError("issue-form-error", "");
  byId("form-issue").reset();
  byId("issue-loan-days").value = "14";

  try {
    const [booksData, membersData] = await Promise.all([
      apiRequest("/api/books?availability=available&sort=title", { method: "GET" }),
      apiRequest("/api/members?status=Active", { method: "GET" }),
    ]);

    const books = booksData.books || [];
    const members = membersData.members || [];

    const bookSelect = byId("issue-book-select");
    bookSelect.innerHTML = books.length
      ? books
          .map(
            (b) =>
              `<option value="${b.id}">${escapeHtml(b.title)} (${b.available_copies} available)</option>`
          )
          .join("")
      : '<option value="">No available books in stock</option>';

    const memberSelect = byId("issue-member-select");
    memberSelect.innerHTML = members.length
      ? members
          .map(
            (m) =>
              `<option value="${m.id}">${escapeHtml(m.full_name)} (${escapeHtml(m.member_code)})</option>`
          )
          .join("")
      : '<option value="">No active members registered</option>';

    byId("dialog-issue").showModal();
  } catch (err) {
    showToast(err.message, "error");
  }
}

function confirmDialog(title, message, confirmLabel = "Confirm", isDanger = true) {
  return new Promise((resolve) => {
    const dialog = byId("dialog-confirm");
    byId("dialog-confirm-title").textContent = title;
    byId("dialog-confirm-message").textContent = message;
    const btn = byId("dialog-confirm-btn");
    btn.textContent = confirmLabel;
    btn.className = isDanger ? "btn btn-danger" : "btn btn-primary";
    dialog.returnValue = "";

    const handleClose = () => {
      const confirmed = dialog.returnValue === "confirm";
      dialog.returnValue = "";
      resolve(confirmed);
    };
    dialog.addEventListener("close", handleClose, { once: true });
    dialog.showModal();
  });
}

function openMobileSidebar() {
  byId("sidebar").classList.add("open");
  byId("btn-open-sidebar").setAttribute("aria-expanded", "true");
}

function closeMobileSidebar() {
  byId("sidebar").classList.remove("open");
  byId("btn-open-sidebar").setAttribute("aria-expanded", "false");
}

function bindEvents() {
  byId("tab-login").addEventListener("click", () => switchAuthTab("login"));
  byId("tab-register").addEventListener("click", () => switchAuthTab("register"));

  document.querySelectorAll(".toggle-password").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = byId(btn.getAttribute("data-target"));
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.setAttribute("aria-pressed", String(show));
      btn.textContent = show ? "Hide" : "Show";
    });
  });

  byId("form-setup-admin").addEventListener("submit", async (e) => {
    e.preventDefault();
    showInlineError("auth-error-banner", "");
    const payload = {
      full_name: byId("setup-name").value.trim(),
      email: byId("setup-email").value.trim(),
      password: byId("setup-password").value,
      setup_token: byId("setup-token").value || null,
    };
    try {
      const data = await apiRequest("/api/auth/setup-admin", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      showToast("Administrator account created.");
      enterApp(data.user);
    } catch (err) {
      showInlineError("auth-error-banner", err.message);
    }
  });

  byId("form-login").addEventListener("submit", async (e) => {
    e.preventDefault();
    showInlineError("auth-error-banner", "");
    const payload = {
      email: byId("login-email").value.trim(),
      password: byId("login-password").value,
    };
    try {
      const data = await apiRequest("/api/auth/login", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      byId("form-login").reset();
      showToast(`Signed in as ${data.user.full_name}`);
      enterApp(data.user);
    } catch (err) {
      showInlineError("auth-error-banner", err.message);
    }
  });

  byId("form-register").addEventListener("submit", async (e) => {
    e.preventDefault();
    showInlineError("auth-error-banner", "");
    const payload = {
      full_name: byId("reg-name").value.trim(),
      email: byId("reg-email").value.trim(),
      phone: byId("reg-phone").value.trim(),
      password: byId("reg-password").value,
    };
    try {
      const data = await apiRequest("/api/auth/register", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      byId("form-register").reset();
      showToast("Member account registered.");
      enterApp(data.user);
    } catch (err) {
      showInlineError("auth-error-banner", err.message);
    }
  });

  byId("btn-logout").addEventListener("click", async () => {
    try {
      await apiRequest("/api/auth/logout", { method: "POST" });
    } catch {
      // Clear client state even if session had already expired
    }
    state.user = null;
    showToast("Signed out.");
    await initAuthScreen();
  });

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchView(btn.getAttribute("data-view"));
    });
  });

  byId("btn-open-sidebar").addEventListener("click", openMobileSidebar);
  byId("btn-close-sidebar").addEventListener("click", closeMobileSidebar);

  byId("btn-view-all-loans").addEventListener("click", () => switchView("circulation"));
  byId("btn-quick-issue").addEventListener("click", openIssueDialog);
  byId("btn-open-issue-loan").addEventListener("click", openIssueDialog);
  byId("btn-open-add-book").addEventListener("click", () => openBookDialog(null));
  byId("btn-open-add-member").addEventListener("click", () => openMemberDialog(null));
  byId("btn-open-add-staff").addEventListener("click", () => {
    showInlineError("staff-form-error", "");
    byId("form-staff").reset();
    byId("dialog-staff").showModal();
  });

  document.querySelectorAll(".dialog-close").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = byId(btn.getAttribute("data-close-dialog"));
      if (target) target.close("cancel");
    });
  });

  byId("form-catalog-filter").addEventListener("submit", (e) => {
    e.preventDefault();
    loadCatalog();
  });
  ["catalog-category", "catalog-availability", "catalog-sort"].forEach((id) => {
    byId(id).addEventListener("change", loadCatalog);
  });

  document.querySelectorAll("[data-loan-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.loanStatusFilter = btn.getAttribute("data-loan-filter");
      document.querySelectorAll("[data-loan-filter]").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      loadLoans();
    });
  });

  byId("form-loan-search").addEventListener("submit", (e) => {
    e.preventDefault();
    loadLoans();
  });

  byId("form-member-search").addEventListener("submit", (e) => {
    e.preventDefault();
    loadMembers();
  });
  byId("member-status-filter").addEventListener("change", loadMembers);

  byId("form-book").addEventListener("submit", async (e) => {
    e.preventDefault();
    showInlineError("book-form-error", "");
    const editId = byId("book-edit-id").value;
    const rawYear = byId("book-year").value.trim();
    const payload = {
      title: byId("book-title").value.trim(),
      author: byId("book-author").value.trim(),
      isbn: byId("book-isbn").value.trim(),
      category: byId("book-category").value.trim(),
      published_year: rawYear ? parseInt(rawYear, 10) : null,
      total_copies: parseInt(byId("book-copies").value, 10),
    };
    try {
      if (editId) {
        await apiRequest(`/api/books/${editId}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        showToast("Book details updated.");
      } else {
        await apiRequest("/api/books", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        showToast("Book added to catalog.");
      }
      byId("dialog-book").close("saved");
      await loadCatalog();
    } catch (err) {
      showInlineError("book-form-error", err.message);
    }
  });

  byId("form-member").addEventListener("submit", async (e) => {
    e.preventDefault();
    showInlineError("member-form-error", "");
    const editId = byId("member-edit-id").value;
    const payload = {
      full_name: byId("member-name").value.trim(),
      email: byId("member-email").value.trim(),
      phone: byId("member-phone").value.trim(),
      status: byId("member-status").value,
    };
    try {
      if (editId) {
        await apiRequest(`/api/members/${editId}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        showToast("Member updated.");
      } else {
        await apiRequest("/api/members", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        showToast("Member registered.");
      }
      byId("dialog-member").close("saved");
      await loadMembers();
    } catch (err) {
      showInlineError("member-form-error", err.message);
    }
  });

  byId("form-issue").addEventListener("submit", async (e) => {
    e.preventDefault();
    showInlineError("issue-form-error", "");
    const bookId = parseInt(byId("issue-book-select").value, 10);
    const memberId = parseInt(byId("issue-member-select").value, 10);
    const loanDays = parseInt(byId("issue-loan-days").value, 10);

    if (!bookId || !memberId) {
      showInlineError("issue-form-error", "Select both an available book and an active member.");
      return;
    }

    try {
      await apiRequest("/api/loans", {
        method: "POST",
        body: JSON.stringify({ book_id: bookId, member_id: memberId, loan_days: loanDays }),
      });
      byId("dialog-issue").close("saved");
      showToast("Book issued successfully.");
      await switchView(state.activeView === "dashboard" ? "dashboard" : "circulation");
    } catch (err) {
      showInlineError("issue-form-error", err.message);
    }
  });

  byId("form-staff").addEventListener("submit", async (e) => {
    e.preventDefault();
    showInlineError("staff-form-error", "");
    const payload = {
      full_name: byId("staff-name").value.trim(),
      email: byId("staff-email").value.trim(),
      role: byId("staff-role").value,
      password: byId("staff-password").value,
    };
    try {
      await apiRequest("/api/staff", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      byId("dialog-staff").close("saved");
      showToast("Staff account created.");
      await loadStaff();
    } catch (err) {
      showInlineError("staff-form-error", err.message);
    }
  });

  // Delegated row actions inside tables
  byId("catalog-tbody").addEventListener("click", async (e) => {
    const editBtn = e.target.closest(".btn-edit-book");
    if (editBtn) {
      const id = Number(editBtn.getAttribute("data-book-id"));
      const book = state.books.find((b) => b.id === id);
      if (book) openBookDialog(book);
      return;
    }
    const delBtn = e.target.closest(".btn-delete-book");
    if (delBtn) {
      const id = Number(delBtn.getAttribute("data-book-id"));
      const book = state.books.find((b) => b.id === id);
      if (!book) return;
      const ok = await confirmDialog(
        "Delete Book",
        `Remove "${book.title}" from the library catalog? Books with active or historical loans cannot be removed.`,
        "Delete Book",
        true
      );
      if (!ok) return;
      try {
        await apiRequest(`/api/books/${id}`, { method: "DELETE" });
        showToast("Book deleted.");
        await loadCatalog();
      } catch (err) {
        showToast(err.message, "error");
      }
    }
  });

  byId("loans-tbody").addEventListener("click", async (e) => {
    const retBtn = e.target.closest(".btn-return-loan");
    if (!retBtn) return;
    const id = Number(retBtn.getAttribute("data-loan-id"));
    const loan = state.loans.find((l) => l.id === id);
    if (!loan) return;
    const fineNote = loan.fine_amount > 0
      ? ` Overdue fine of $${loan.fine_amount.toFixed(2)} applies.`
      : "";
    const ok = await confirmDialog(
      "Confirm Book Return",
      `Mark "${loan.book_title}" borrowed by ${loan.member_name} as returned?${fineNote}`,
      "Confirm Return",
      false
    );
    if (!ok) return;
    try {
      await apiRequest(`/api/loans/${id}/return`, { method: "POST" });
      showToast("Book returned and inventory updated.");
      await loadLoans();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  byId("members-tbody").addEventListener("click", async (e) => {
    const editBtn = e.target.closest(".btn-edit-member");
    if (editBtn) {
      const id = Number(editBtn.getAttribute("data-member-id"));
      const member = state.members.find((m) => m.id === id);
      if (member) openMemberDialog(member);
      return;
    }
    const delBtn = e.target.closest(".btn-delete-member");
    if (delBtn) {
      const id = Number(delBtn.getAttribute("data-member-id"));
      const member = state.members.find((m) => m.id === id);
      if (!member) return;
      const ok = await confirmDialog(
        "Remove Member",
        `Remove member "${member.full_name}" (${member.member_code})? Members with loan history cannot be deleted.`,
        "Remove Member",
        true
      );
      if (!ok) return;
      try {
        await apiRequest(`/api/members/${id}`, { method: "DELETE" });
        showToast("Member removed.");
        await loadMembers();
      } catch (err) {
        showToast(err.message, "error");
      }
    }
  });
}

async function bootstrap() {
  bindEvents();
  try {
    const me = await apiRequest("/api/auth/me", { method: "GET" });
    if (me && me.user) {
      enterApp(me.user);
      return;
    }
  } catch {
    // Not signed in yet; show auth screen
  }
  await initAuthScreen();
}

document.addEventListener("DOMContentLoaded", bootstrap);
