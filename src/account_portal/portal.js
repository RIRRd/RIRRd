"use strict";
const byId = id => document.getElementById(id);
const modal = byId("modal");
const body = byId("dialog-body");
const content = byId("content");
const tabKey = "rirrd-operator-csrf";
let csrf = sessionStorage.getItem(tabKey);
let data = null, tab = "Maintainers", mode = "login", download = null, timer;
const date = seconds => new Date(seconds * 1000).toLocaleString();

function node(tag, text = "", classes = "") {
  const el = document.createElement(tag);
  if (text) el.textContent = text;
  if (classes) el.className = classes;
  return el;
}

function notify(text, error = false) {
  const target = byId(modal.open ? "modal-status" : "status");
  target.classList.toggle("error", error);
  target.textContent = text;
}

async function run(fn, button) {
  if (button) button.disabled = true;
  notify("");
  try { await fn(); }
  catch (e) { notify(e.message || "Request failed. Try again.", true); }
  finally { if (button) button.disabled = false; }
}

function button(text, fn, classes = "") {
  const el = node("button", text, classes);
  el.type = "button";
  el.onclick = () => run(fn, el);
  return el;
}

function input(form, title, name, type = "text", defaultValue = "") {
  const label = node("label", title);
  const field = node(type === "textarea" ? type : "input");
  if (type !== "textarea") field.type = type;
  field.id = field.name = name;
  field.autocomplete = type === "password" ? "current-password" : "off";
  field.required = true;
  field.spellcheck = false;
  field.value = defaultValue;
  if (name === "user") { field.pattern = "[a-z0-9_\\-]{1,48}"; field.maxLength = 48; }
  if (name === "code") { field.autocomplete = "one-time-code"; field.maxLength = 32; }
  label.append(field);
  form.append(label);
  return field;
}

function submit(form, title, fn) {
  const go = node("button", title, "primary wide");
  go.type = "submit";
  form.append(go);
  form.onsubmit = e => { e.preventDefault(); run(() => fn(new FormData(form)), go); };
}

function dialog(title) {
  if (download) URL.revokeObjectURL(download);
  download = null;
  byId("task").textContent = title;
  byId("modal-status").textContent = "";
  body.replaceChildren();
  if (!modal.open) modal.showModal();
  modal.scrollTop = 0;
}

function close() {
  if (download) URL.revokeObjectURL(download);
  download = null;
  body.replaceChildren();
  modal.close();
}
byId("close").onclick = close;
modal.oncancel = e => { e.preventDefault(); close(); };

async function api(endpoint, payload = {}) {
  const headers = {"Content-Type":"application/json", "X-RIRRd-Portal":"1"};
  if (csrf) headers["X-RIRRd-CSRF"] = csrf;
  const response = await fetch("/api/" + endpoint, {
    method:"POST", cache:"no-store", credentials:"same-origin", redirect:"error",
    headers, body:JSON.stringify(payload)
  });
  if (!response.ok) {
    const message = response.status === 429 ? "Another verification is in progress. Try again shortly." :
      "Could not verify this request. Check the details or sign in again.";
    throw Object.assign(Error(message), {status:response.status});
  }
  const result = await response.json();
  if (result.csrf) { csrf = result.csrf; sessionStorage.setItem(tabKey, csrf); }
  return result;
}

async function refresh() {
  data = await api("view");
  clearTimeout(timer);
  const signedIn = !!data.operator;
  byId("workspace").hidden = byId("logout").hidden = !signedIn;
  byId("entry").hidden = signedIn;
  if (signedIn) {
    byId("operator").textContent = data.operator;
    byId("role").textContent = data.administrator ? "Administrator" : "Operator";
    byId("lifetime").textContent = "Session ends by " + date(data.expires);
    timer = setTimeout(() => location.reload(),
      Math.min(600000, Math.max(1, data.expires * 1000 - Date.now())));
    render();
  } else {
    byId("operator").textContent = "";
    content.replaceChildren();
    byId("tabs").replaceChildren();
  }
}

async function guest(message) {
  sessionStorage.removeItem(tabKey);
  csrf = null;
  tab = "Maintainers";
  accessMode("login");
  byId("access").reset();
  await api("open");
  await refresh();
  notify(message);
}

byId("logout").onclick = () => run(async () => {
  try { await api("logout"); }
  finally { close(); await guest("Signed out."); }
});

function accessMode(value) {
  mode = value;
  const hints = {
    login:["Sign in","Enter your operator name to prepare a one-time signing challenge."],
    enroll:["Accept an invitation","Use the name in your invitation. Paste only your P-256 public key."],
    recover:["Recover your password","Use your signing key and a code sent to your verified mailbox. Recovery removes your grants and tokens."]
  };
  byId("entry-title").textContent = hints[mode][0];
  byId("entry-hint").textContent = hints[mode][1];
  byId("join-method").hidden = byId("join-key").hidden = mode !== "enroll";
  byId("public-key").required = mode === "enroll";
  for (const el of byId("modes").children) el.setAttribute("aria-pressed", String(el.dataset.mode === value));
  notify("");
}
for (const el of byId("modes").children) el.onclick = () => accessMode(el.dataset.mode);

function checkedKey(value) {
  const key = value.trim();
  if (!key.startsWith("-----BEGIN PUBLIC KEY-----") || key.includes("PRIVATE"))
    throw Error("Select the public P-256 PEM file. Keep your private key on the signer.");
  return key;
}

byId("access").onsubmit = e => {
  e.preventDefault();
  run(async () => {
    const intent = {operation:mode, user:byId("username").value};
    if (mode === "enroll") {
      intent.public_key = checkedKey(byId("public-key").value);
      if (byId("invite-type").value === "key") intent.operation = "enroll_key";
    }
    await challenge(intent);
  }, byId("access-continue"));
};

async function challenge(intent) {
  const {message, expires, key_digest} = await api("start", intent);
  const op = intent.operation, action = intent.request?.action;
  const enroll = op === "enroll" || op === "enroll_key", recover = op === "recover";
  const change = action === "change_password";
  const code = op === "enroll" || recover || op === "address";
  const reset = enroll || recover || change || action === "change_key" || op === "address";
  dialog("Sign the challenge");
  body.append(node("p", "Check the operator, action and scope before signing. This request expires at " + date(expires) + "."));
  if (key_digest) {
    body.append(node("p", "Confirm this fingerprint with the key holder through a trusted channel before signing."),
      node("pre", key_digest));
  }
  const text = node("pre", message);
  text.id = "challenge";
  const file = node("a", "Download challenge", "download");
  download = URL.createObjectURL(new Blob([message], {type:"text/plain"}));
  file.href = download;
  file.download = "challenge.txt";
  const help = node("details");
  help.append(node("summary", "Sign on your separate device"),
    node("p", "Use your P-256 key to sign the exact downloaded bytes, including the final newline."),
    node("pre", "openssl dgst -sha256 -sign operator-key.pem -out proof.der challenge.txt"),
    node("p", "Return only proof.der. Never upload your private key."));
  const form = node("form");
  const signature = input(form, "DER signature", "proof", "file");
  signature.accept = ".der,.sig";
  if (code) {
    if (!enroll) form.append(node("p", "If eligible, a one-time code will arrive at the verified address. Check your inbox."));
    input(form, "Verification code", "code");
  }
  if (!enroll && !recover) input(form, "Operator password", "password", "password");
  if (change || recover || enroll) {
    form.append(node("p", "Choose at least 15 characters, up to 72 UTF-8 bytes."));
    for (const [name,title] of [["secret","New password"],["confirm","Repeat password"]]) {
      const pass = input(form, title, name, "password");
      pass.autocomplete = "new-password";
      pass.minLength = 15;
    }
  }
  if (action === "migrate") input(form, "Existing maintainer password", "secret", "password");
  body.append(text, file, help, form);
  submit(form, "Verify and continue", async fields => {
    const sig = fields.get("proof");
    if (sig.size < 8 || sig.size > 80) throw Error("Choose the signed DER proof from your signer.");
    const bytes = new Uint8Array(await sig.arrayBuffer());
    if (bytes[0] !== 48) throw Error("A DER-encoded signature is required.");
    const payload = {signature:btoa(String.fromCharCode(...bytes))};
    for (const field of ["secret","password","code"]) if (fields.has(field)) payload[field] = fields.get(field);
    if (fields.has("confirm") && (fields.get("confirm") !== payload.secret ||
        new TextEncoder().encode(payload.secret).length > 72)) throw Error("Check your new password and its length.");
    let output;
    try { output = await api("finish", payload); }
    catch (error) {
      const refused = error.status === 403;
      const busy = error.status === 429;
      dialog(refused ? "Verification failed" : busy ? "Service busy" : "Result unconfirmed");
      const hint = refused ? "Check your credentials, scope and expiry, then prepare a new challenge." :
        busy ? "The server was busy before it could verify the proof. Wait briefly and prepare a new challenge." :
        "The server may have committed this request. Check the current registry record or account activity before retrying. Revoke any newly issued token you could not save.";
      body.append(node("p",hint), button("Return", close, "wide"));
      return;
    }
    close();
    if (reset) return guest("Changes saved. Sign in with your current credentials.");
    if (output.api_key) {
      dialog("Save your API token");
      const secret = node("pre", output.api_key);
      secret.id = "issued-token";
      body.append(node("p","This value appears only once. Store it in your secret manager."), secret,
        button("I saved the token", close, "primary wide"));
    }
    if (op === "login") tab = "Maintainers";
    await refresh();
    if (output.published) notify("Registry change committed.");
    else if (op === "invite_key") notify("Key approved for 15 minutes. The operator can now join with the matching key.");
    else if (op === "invite") notify("Invitation queued. The code expires in 15 minutes.");
    else if (!output.api_key && op !== "login") notify("Changes saved.");
  });
}

function publish(grant) {
  dialog("Edit a registry object");
  const form = node("form");
  const label = node("label", "Operation");
  const operation = node("select");
  operation.id = operation.name = "action";
  for (const value of grant.scope.operations) {
    const option = node("option", value[0].toUpperCase() + value.slice(1));
    option.value = value;
    operation.append(option);
  }
  label.append(operation);
  form.append(label);
  const lookup = node("fieldset");
  const objectClass = node("select");
  objectClass.id = "lookup-class";
  const classLabel = node("label", "Object class");
  for (const name of grant.scope.classes) objectClass.append(new Option(name, name));
  classLabel.append(objectClass);
  lookup.append(node("legend","Load an existing record"), classLabel);
  const key = input(lookup,"Primary key", "lookup-key");
  key.required = false;
  key.removeAttribute("name");
  key.maxLength = 512;
  const loaded = node("p");
  loaded.setAttribute("role","status");
  let selection = null, loading = false, reviewing = false;
  const editor = input(form, "RPSL object", "object_text", "textarea");
  const load = button("Load object", async () => {
    if (loading || selection || reviewing) return;
    const target = {action:operation.value, class:objectClass.value, key:key.value.trim()};
    if (!target.key) throw Error("Enter the primary key exactly as it appears in the registry.");
    if (editor.value && !confirm("Replace the editor contents and load this record?")) return;
    loading = true;
    editor.value = "";
    update();
    try {
      const record = await api("object", {grant:grant.grant, ...target});
      if (!form.isConnected) return;
      if (!Number.isSafeInteger(record.serial)) throw Error("Use the command line for this serial.");
      selection = {...target, serial:record.serial};
      editor.value = record.object_text;
      loaded.textContent = "Loaded " + target.class + " " + target.key + " at serial " + record.serial;
    } finally {
      loading = false;
      update();
    }
  });
  const clear = button("Clear record", () => {
    if (!selection || reviewing) return;
    if (!editor.readOnly && !confirm("Discard the loaded draft?")) return;
    selection = null;
    editor.value = key.value = loaded.textContent = "";
    update();
    key.focus();
  });
  lookup.append(load,clear,loaded);
  form.insertBefore(lookup,editor.parentElement);
  function update() {
    const busy = loading || reviewing;
    operation.disabled = key.disabled = objectClass.disabled = busy || !!selection;
    lookup.hidden = operation.value === "create";
    load.hidden = !!selection;
    clear.hidden = !selection;
    editor.readOnly = busy || selection?.action === "delete";
    form.querySelector('[type="submit"]').disabled = busy;
  }
  operation.onchange = update;
  editor.className = "rpsl";
  editor.maxLength = 7600;
  editor.rows = 10;
  editor.placeholder = "Paste one complete object including mnt-by and source";
  body.append(node("p", grant.maintainer + " · " + grant.source + " · " + grant.scope.classes.join(", ")),
    node("p", "Leave out credentials. For edits, load the current record or paste a complete object. Review the full change before signing."), form);
  submit(form, "Review change", async () => {
    if (loading || reviewing) return;
    if (selection && (selection.action !== operation.value || selection.class !== objectClass.value ||
        selection.key !== key.value.trim())) throw Error("Clear this record and load the intended object again.");
    if (!editor.value.trim()) throw Error("Load or paste an object to review.");
    const intent = {operation:"publish", grant:grant.grant, action:operation.value, object_text:editor.value};
    if (selection) intent.serial = selection.serial;
    reviewing = true;
    update();
    try { await challenge(intent); }
    finally { reviewing = false; update(); }
  });
  update();
}

function request(action, fields = {}) {
  return challenge({operation:"manage", request:{action, ...fields}});
}

function selectFields(parent, title, name, values, checked) {
  const group = node("fieldset");
  group.append(node("legend", title));
  for (const value of values) {
    const label = node("label");
    const box = node("input");
    box.type = "checkbox"; box.name = name; box.value = value;
    box.checked = checked.includes(value);
    label.append(box, document.createTextNode(value));
    group.append(label);
  }
  parent.append(group);
}

function grantForm(type, grant) {
  const token = type === "issue_token";
  const linking = type === "migrate";
  const form = node("form");
  dialog(token ? "Issue API token" : linking ? "Link maintainer" : "Delegate access");
  if (linking) {
    const label = node("label", "Authoritative source");
    const source = node("select");
    source.id = source.name = "source";
    for (const s of data.sources) source.append(new Option(s,s));
    label.append(source); form.append(label);
    input(form, "Maintainer", "maintainer").placeholder = "EXAMPLE-MNT";
  } else {
    form.append(node("p",grant.maintainer + " · " + grant.source + " · " + grant.user));
  }
  if (!token) input(form, "Grant access to", "user", "text", linking ? data.operator : "");
  const scope = grant?.scope;
  const classes = scope?.classes ?? ["person","role","route","route6","aut-num","as-set","route-set","filter-set","peering-set","rtr-set","inet-rtr","as-block","domain","inetnum","inet6num","organisation","irt"];
  const ops = scope?.operations ?? ["create","modify","delete"];
  selectFields(form,"Object classes","classes",classes,[]);
  selectFields(form,"Operations","operations",ops,[]);
  const maximum = Math.min(Date.now()/1000 + (token ? 90 : 365)*86400, scope?.expires ?? Infinity);
  const days = input(form,"Lifetime in days","days","number",String(Math.min(token ? 30 : 90,Math.max(1,Math.floor((maximum-Date.now()/1000)/86400)))));
  days.min = "1"; days.max = token ? "90" : "365";
  if (scope) form.append(node("p", "Access ends no later than " + date(scope.expires) + "."));
  submit(form, "Review scope", fields => {
    const scope = {classes:fields.getAll("classes"), operations:fields.getAll("operations"),
      expires:Math.floor(Math.min(maximum,Date.now()/1000+Number(fields.get("days"))*86400))};
    if (!scope.classes.length || !scope.operations.length) throw Error("Select at least one class and operation.");
    const values = linking ? {source:fields.get("source"),maintainer:fields.get("maintainer").trim().toUpperCase()} : {grant:grant.grant};
    if (!token) values.user = fields.get("user");
    return request(type,{...values,scope});
  });
  body.append(form);
}

function keyInvitation() {
  dialog("Invite by public key");
  const form = node("form");
  input(form, "New operator name", "user");
  const field = input(form, "Operator’s P-256 public key", "recipient-key", "textarea");
  field.rows = 5;
  field.maxLength = 4096;
  field.placeholder = "-----BEGIN PUBLIC KEY-----";
  body.append(node("p", "Verify the operator’s identity and confirm their public key independently. Signing approves this exact key for 15 minutes. The new account starts without permissions."), form);
  submit(form, "Review invitation", fields => challenge({
    operation:"invite_key", user:fields.get("user"), public_key:checkedKey(fields.get("recipient-key"))
  }));
}

function emailForm(invite) {
  dialog(invite ? "Invite an operator" : "Verify a recovery address");
  const form = node("form");
  if (invite) input(form,"New operator name","user");
  input(form, "Email address","email","email");
  submit(form, "Prepare challenge", fields => challenge({operation:invite ? "invite" : "address",...Object.fromEntries(fields)}));
  body.append(form);
}

function panel(title, action) {
  const heading = node("div","","title-row");
  heading.append(node("h2",title));
  if (action) heading.append(action);
  const box = node("div","","panel");
  content.append(heading,box);
  return box;
}

function row(box,title,details,actions = []) {
  const item = node("div","","row");
  const label = node("div");
  label.append(node("h3",title));
  for (const line of details) label.append(node("p",line));
  item.append(label);
  if (actions.length) {
    const controls = node("div","","actions");
    controls.append(...actions); item.append(controls);
  }
  box.append(item);
}

function empty(box, title, hint) {
  const el = node("div","","empty");
  el.append(node("h3",title),node("p",hint)); box.append(el);
}

function scopeLines(scope) {
  return [scope.classes.join(", ") + " · " + scope.operations.join(", "), "Expires " + date(scope.expires)];
}

function render() {
  content.replaceChildren();
  const tabs = ["Maintainers","Tokens",...(data.administrator ? ["Operators"] : []),"Security","Activity"];
  const controls = byId("tabs");
  controls.replaceChildren();
  for (const name of tabs) {
    const item = button(name, () => {tab=name; render();});
    item.setAttribute("aria-pressed",String(tab === name));
    controls.append(item);
  }
  const me = data.operator;
  if (tab === "Maintainers") {
    const box = panel("Maintainer access",data.administrator && button("Link maintainer",()=>grantForm("migrate"),"primary"));
    for (const grant of data.grants) {
      const own = grant.user === me;
      const actions = [];
      if (own) actions.push(button("Edit object",()=>publish(grant),"primary"));
      if (own) actions.push(button("Issue token",()=>grantForm("issue_token",grant)));
      if (own && !grant.parent) actions.push(button("Delegate",()=>grantForm("delegate",grant)));
      actions.push(button("Revoke",()=>request("revoke_grant",{grant:grant.grant}),"danger"));
      row(box,grant.maintainer + " · " + grant.source,[(grant.parent?"Delegated to ":"Linked to ")+grant.user,...scopeLines(grant.scope)],actions);
    }
    if (!data.grants.length) empty(box,"No linked maintainers",data.administrator ?
      "Link a maintainer using its existing password to create a scoped grant." :
      "A maintainer or administrator can delegate access to your operator name.");
  } else if (tab === "Tokens") {
    const box = panel("API tokens");
    for (const token of data.tokens) {
      const g = data.grants.find(item=>item.grant===token.grant);
      row(box,g.maintainer + " · " + g.user, ["ID " + token.token_id,...scopeLines(token.scope)],
        [button("Revoke token",()=>request("revoke_token",{token_id:token.token_id}),"danger")]);
    }
    if (!data.tokens.length) empty(box,"No active tokens","Issue a token from a maintainer grant.");
  } else if (tab === "Operators") {
    const box = panel("Operators",button("Invite by key",keyInvitation,"primary"));
    box.append(button("Invite operator",()=>emailForm(true)),node("p","Use Invite by key for enrolment without email. Invite operator sends an email code."));
    for (const invite of data.invitations) {
      row(box,invite.user,[(invite.key_bound ? "Approved key" : "Email invitation") + " · Expires " + date(invite.expires)],
        [button("Cancel invitation",()=>challenge({operation:"cancel_invite",user:invite.user}),"danger")]);
    }
    for (const user of data.users) {
      const actions = user.admin ? [] : [button(user.disabled?"Enable":"Disable",()=>request(user.disabled?"enable":"disable",{user:user.user})),
        button("Remove",()=>request("remove_user",{user:user.user}),"danger")];
      row(box,user.user,[user.admin?"Administrator":user.disabled?"Disabled":"Active","Key ID "+user.key_digest],actions);
    }
  } else if (tab === "Security") {
    const box = panel("Account security");
    row(box,"Recovery address",[data.email || "No verified address"],[button("Verify address",()=>emailForm(false))]);
    row(box,"Password",["Changing your password revokes all your grants and tokens."],
      [button("Change password",()=>request("change_password"))]);
    row(box,"Signing key",["Key ID "+data.users.find(u=>u.user===me).key_digest,
      "Replacing your public key revokes all your grants and tokens."],
      [button("Change key",()=>{
        dialog("Replace public key");
        const form = node("form");
        input(form,"New public P-256 key","public_key","textarea");
        submit(form,"Sign with current key",fields=>request("change_key",{public_key:checkedKey(fields.get("public_key"))}));
        body.append(form);
      })]);
  } else {
    const box = panel("Recent account changes");
    for (const item of [...data.audit].reverse()) row(box,item.action.replaceAll("_"," "),[item.target,date(item.time)+" · "+item.actor]);
    if (!data.audit.length) empty(box,"No changes yet","Account changes will appear here.");
  }
}

run(async () => {
  accessMode("login");
  if (csrf) {
    try { await refresh(); return; } catch { /* expired session */ }
  }
  await guest("");
});
