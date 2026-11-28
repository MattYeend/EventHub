"use strict";

// The access token lives only in this variable: never in cookies or web storage.
(() => {
  let token = null;

  const $ = (id) => document.getElementById(id);

  function setStatus(message, isError) {
    const el = $("status");
    el.textContent = message;
    el.className = isError ? "error" : "ok";
  }

  function showSignedIn(signedIn) {
    $("login-panel").hidden = signedIn;
    $("admin-panel").hidden = !signedIn;
  }

  async function api(path, options = {}) {
    const headers = { Accept: "application/json" };
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    if (token) headers.Authorization = "Bearer " + token;
    const response = await fetch(path, {
      method: options.method || "GET",
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      cache: "no-store",
      credentials: "omit",
    });
    if (response.status === 204) return null;
    let data = null;
    try {
      data = await response.json();
    } catch (error) {
      data = null;
    }
    if (!response.ok) {
      const detail =
        data && typeof data.detail === "string" ? data.detail : "Please check the values entered";
      throw new Error(detail);
    }
    return data;
  }

  function onSubmit(id, handler) {
    $(id).addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        await handler();
      } catch (error) {
        setStatus(error.message, true);
      }
    });
  }

  function cell(text) {
    const td = document.createElement("td");
    td.textContent = text;
    return td;
  }

  async function update(id, change) {
    try {
      await api("/users/" + id, { method: "PATCH", body: change });
      setStatus("User updated", false);
    } catch (error) {
      setStatus(error.message, true);
    }
    await load();
  }

  function roleCell(user) {
    const td = document.createElement("td");
    const select = document.createElement("select");
    for (const role of ["admin", "ingest", "reporter"]) {
      const option = document.createElement("option");
      option.value = role;
      option.textContent = role;
      option.selected = role === user.role;
      select.append(option);
    }
    select.addEventListener("change", () => update(user.id, { role: select.value }));
    td.append(select);
    return td;
  }

  function activeCell(user) {
    const td = document.createElement("td");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = user.is_active;
    box.setAttribute("aria-label", "Active: " + user.username);
    box.addEventListener("change", () => update(user.id, { is_active: box.checked }));
    td.append(box);
    return td;
  }

  function actionCell(user) {
    const td = document.createElement("td");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Reset password";
    button.addEventListener("click", () => {
      $("reset-id").value = String(user.id);
      $("reset-password").focus();
    });
    td.append(button);
    return td;
  }

  function renderUsers(users) {
    const body = $("users");
    body.replaceChildren();
    for (const user of users) {
      const row = document.createElement("tr");
      row.append(
        cell(String(user.id)),
        cell(user.username),
        roleCell(user),
        activeCell(user),
        actionCell(user),
      );
      body.append(row);
    }
  }

  async function load() {
    const me = await api("/me");
    $("who").textContent = me.username + " (" + me.role + ")";
    try {
      renderUsers(await api("/users?limit=200"));
    } catch (error) {
      renderUsers([]);
      setStatus(error.message, true);
    }
  }

  function signOutLocally() {
    token = null;
    renderUsers([]);
    showSignedIn(false);
  }

  onSubmit("login-form", async () => {
    const body = { username: $("login-username").value, password: $("login-password").value };
    const otp = $("login-otp").value.trim();
    if (otp) body.otp = otp;
    const result = await api("/auth/login", { method: "POST", body });
    token = result.access_token;
    $("login-password").value = "";
    $("login-otp").value = "";
    showSignedIn(true);
    setStatus(
      result.must_change_password
        ? "Signed in. Change your temporary password below."
        : "Signed in",
      false,
    );
    await load();
  });

  $("logout").addEventListener("click", async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } catch (error) {
      // The session may already have expired; signing out locally is still correct.
    }
    signOutLocally();
    setStatus("Signed out", false);
  });

  onSubmit("password-form", async () => {
    await api("/auth/change-password", {
      method: "POST",
      body: { current_password: $("pw-current").value, new_password: $("pw-new").value },
    });
    $("pw-current").value = "";
    $("pw-new").value = "";
    signOutLocally();
    setStatus("Password changed. Sign in again with the new password.", false);
  });

  $("mfa-enrol").addEventListener("click", async () => {
    try {
      const result = await api("/auth/mfa/enrol", { method: "POST" });
      $("mfa-secret").textContent = result.secret;
      $("mfa-uri").textContent = result.otpauth_uri;
      setStatus("Add the secret to your authenticator app, then confirm with a code.", false);
    } catch (error) {
      setStatus(error.message, true);
    }
  });

  onSubmit("mfa-form", async () => {
    await api("/auth/mfa/confirm", { method: "POST", body: { code: $("mfa-code").value.trim() } });
    $("mfa-code").value = "";
    $("mfa-secret").textContent = "";
    $("mfa-uri").textContent = "";
    setStatus("Multi-factor authentication enabled", false);
    await load();
  });

  onSubmit("create-form", async () => {
    await api("/users", {
      method: "POST",
      body: {
        username: $("create-username").value,
        password: $("create-password").value,
        role: $("create-role").value,
      },
    });
    $("create-username").value = "";
    $("create-password").value = "";
    setStatus("User created. They must change the temporary password at first sign-in.", false);
    await load();
  });

  onSubmit("reset-form", async () => {
    const id = $("reset-id").value;
    if (!/^[0-9]+$/.test(id)) throw new Error("Choose a user first");
    await api("/users/" + id + "/reset-password", {
      method: "POST",
      body: { new_password: $("reset-password").value },
    });
    $("reset-password").value = "";
    setStatus("Password reset. The user must change it at the next sign-in.", false);
  });
})();