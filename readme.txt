=== Authentry - Face ID, Fingerprint & Passkey Login ===
Contributors:      hosseinalehabib
Tags:              passkey, passwordless login, webauthn, face id, fingerprint
Requires at least: 6.0
Tested up to:      7.2
Requires PHP:      7.4
Stable tag:        1.3.0
License:           GPL-2.0+
License URI:       https://www.gnu.org/licenses/gpl-2.0.html

Passkey login for WordPress and WooCommerce. Passwordless sign-in with Face ID, fingerprint, Touch ID, Windows Hello, and security keys.


== Description ==

## 🔐 Passkey Login for WordPress and WooCommerce

**Authentry** adds **passkey login** (passwordless login) to WordPress and WooCommerce. Customers, members, and admins sign in with **Face ID, Touch ID, fingerprint, Windows Hello**, or a **hardware security key** such as YubiKey. One tap or one glance, and they're in.

No passwords to type or reset, and nothing to phish. Passkeys are built on the **WebAuthn / FIDO2 standard**, the same technology Google, Apple, and Microsoft use for their own accounts. Authentry brings that security to any WordPress site, **completely free**, with no Pro version and no locked features.

---

### 👆 Biometric Login Your Users Already Know

Your users unlock their phones with a fingerprint or Face ID dozens of times a day. With Authentry, signing in to your site works the same way:

1. The user taps **Sign in with Passkey**.
2. They confirm with Face ID, Touch ID, Android fingerprint, Windows Hello, or a security key.
3. They're signed in and redirected where you choose.

With **usernameless login** on, they don't even type their email. The browser shows their saved passkey and signs them in.

💡 **Perfect for:** WooCommerce stores, membership and subscription sites, LMS and community sites, and admins who want a faster, more secure wp-admin login.

---

### 🛒 Faster WooCommerce Login

Returning customers who forget their password often abandon their cart. Authentry adds a passkey button to the WooCommerce **My Account login and registration forms**, lets new customers create a passkey while they register, and adds a **Security Keys** tab (or a section in Account details) where customers manage their passkeys.

---

### 🛡️ Secure by Design

* **Phishing-resistant**: a passkey only works on the site it was created for, so fake login pages can't steal it.
* **No shared secrets**: only the public key is stored on your server. The private key never leaves the user's device.
* **Replay protection**: single-use challenges bound to the visitor's browser, plus strict signature counter checks.
* **Respects your security plugins**: lockouts, banned users, and accounts pending approval from other plugins still apply to passkey logins.
* **Account privacy**: by default, sign-in errors never reveal whether a username or email exists.
* **Rate limiting** per endpoint and visitor IP, with correct IP detection behind Cloudflare and trusted proxies.

---

## ✨ Key Features

* 🚫 **Passwordless login**: tap a fingerprint or glance at the camera to sign in instantly
* 👆 **Biometric authentication**: Face ID, Touch ID, Android fingerprint, and Windows Hello
* 🔑 **Hardware security keys**: YubiKey, Google Titan, and any FIDO2 key
* 👤 **Usernameless sign-in**: discoverable passkeys let users skip typing their email, with an automatic fallback for older devices
* 🛒 **WooCommerce integration**: passkey buttons on login and registration forms, plus passkey management in My Account
* ✨ **Passkey suggestions in the username field**: supported browsers offer saved passkeys in the username field's autofill list
* 🧾 **Checkout sign-in**: returning customers can sign in with a passkey at WooCommerce checkout and keep their cart
* 🏷️ **Automatic passkey names**: new passkeys are named after the provider (for example Google Password Manager or Windows Hello) or the device, and can be renamed at any time
* ⚙️ **Passkey management**: users view, rename, and delete passkeys from their WP Admin profile, WooCommerce My Account, or any page with `[authentry_manage]`
* 👮 **Admin control**: administrators can review, rename, and remove passkeys on any user's profile, and require a PIN or biometric check (user verification)
* 🤝 **Works with 2FA plugins**: a passkey login satisfies Two Factor and WP 2FA (configurable)
* 📌 **Three shortcodes**: `[authentry_button]` to sign in, `[authentry_register]` to add a passkey, `[authentry_manage]` for the full management UI
* 🔔 **Passkey reminders**: optionally remind users without a passkey to add one, in wp-admin and WooCommerce
* 🛡️ **FIDO2 / WebAuthn compliant**: follows the W3C WebAuthn Level 2 specification, with ES256 and RS256 support
* 🧰 **Developer-friendly**: actions, filters, REST API, and a `window.Authentry` JavaScript API
* 🎨 **Tabbed settings page**: General, Appearance, Security, Advanced, and Integration
* 🌙 **Dark mode support** out of the box
* 🌍 **Translation-ready**: every string can be translated
* 🪶 **Lightweight**: no external services, no tracking, no build tools, and nothing loaded from third-party servers

---

## 🌐 Supported Browsers

* Chrome 67+ (desktop and Android)
* Safari 16+ (macOS and iOS)
* Firefox 60+
* Microsoft Edge 18+
* Samsung Internet 9.0+

---

## 📋 Shortcode Reference

### Sign-In Button (guests)

`[authentry_button label="Sign in with Passkey" style="default" redirect="" class=""]`

### Add a Passkey (logged-in users only)

`[authentry_register label="Add a passkey" style="default" class="" reload="1"]`

Omit `label` to use the value set in Appearance settings. Set `reload="0"` to stay on the page after a successful registration.

### Full Passkey Management UI (logged-in users only)

`[authentry_manage class="" title=""]`

Lists all passkeys with rename, delete, and add controls, the same UI shown in WooCommerce My Account and the WP Admin profile page. Scripts load automatically.

---

### Shortcode Attributes - `[authentry_button]`

* `label`: button text (default: from Appearance settings)
* `style`: `default`, `outline`, or `ghost`
* `redirect`: URL to send the user after a successful login
* `class`: additional CSS class names

### Shortcode Attributes - `[authentry_register]`

* `label`: button text (default: from Appearance settings)
* `style`: `default`, `outline`, or `ghost`
* `class`: extra CSS class on the wrapper
* `reload`: `1` (default) reloads the page after registration; `0`, `false`, or `no` stays on the current page

### Shortcode Attributes - `[authentry_manage]`

* `class`: extra CSS class on the wrapper
* `title`: optional section heading (default: "Security Keys"; also filterable via `authentry_manage_heading`)

---

## 🔧 Custom Login Pages

Already have a custom login page? No problem. Just drop the Authentry button in and keep your existing form. No need to rebuild anything.

**✅ Recommended: Shortcode**

1. Edit your custom login page
2. Add a Shortcode block:

`[authentry_button]`

3. Optionally, pass attributes:

`[authentry_button label="Sign in with Passkey" redirect="https://yoursite.com/my-account/" style="outline"]`

Authentry automatically enqueues its CSS and JavaScript on standard front-end pages. No extra setup needed.

---

**Alternative: PHP Template**

In your login template file:

`do_action( 'authentry_render_button', [ 'redirect' => home_url( '/my-account/' ) ] );`

Any missing keys fall back to your **Authentry > Appearance** and **General** settings.

---

### Username / Email Field (non-usernameless flow)

When usernameless login is off, or when a browser falls back from discovery mode, Authentry looks for a username or email field using these selectors:

* `#user_login` (WordPress default)
* `input[name="username"]`
* `input[name="email"]`

If the field is already filled when the user clicks the button, that value is sent automatically. If it's empty, the user is prompted. With usernameless login on, users can often sign in without typing anything at all.

---

### Let Users Manage Their Passkeys

On any member dashboard or account page (logged-in users), add the full management UI:

`[authentry_manage]`

Or just the "Add a passkey" button with no list:

`[authentry_register]`

In a theme template:

`do_action( 'authentry_render_manage', [ 'title' => 'Security Keys' ] );`

---

### Page Builders & Late-Rendered Output

If the button is printed after `wp_enqueue_scripts`, for example in some page builders or AJAX-loaded forms, fire this hook once before output:

`do_action( 'authentry_enqueue_public_assets' );`

The `[authentry_register]` and `[authentry_manage]` shortcodes handle this automatically. Use the same hook in custom templates if styles or scripts appear to be missing.

---

### Redirects & Customization

* **Per-button redirect:** `redirect` attribute on `[authentry_button]`, or the `redirect` key in `authentry_render_button`
* **Global redirect:** **Authentry > General > Redirect URL after login**, or the `authentry_redirect_url` filter
* **Button HTML:** `authentry_button_html` filter

---

### For Developers

See **Authentry > Integration** in the admin for the full reference of shortcodes, actions, filters, and REST API endpoints (`/wp-json/authentry/v1/...`). The global `window.Authentry` object is also available for advanced JavaScript integrations.

**Hook-Only Example (theme login template)**

Step 1 - In your login markup:

`do_action( 'authentry_render_button', [ 'context' => 'my-theme-login' ] );`

Step 2 - In `functions.php` or your login class:

`add_filter( 'authentry_login_username_selectors', function( $selectors ) {
    $selectors[] = '#my-login-email';
    return $selectors;
} );`

`add_filter( 'authentry_redirect_url', function( $url, $user ) {
    return home_url( '/account/' );
}, 10, 2 );`

---

## 🧑‍💻 Developer Hooks

### Actions - Render UI in Theme Templates

`do_action( 'authentry_render_button', $args );`
`do_action( 'authentry_render_manage', [ 'class' => '', 'title' => '' ] );`
`do_action( 'authentry_render_passkey_reminder', [ 'context' => 'member-dashboard' ] );`

### Filters

* `authentry_creation_options`: modify WebAuthn credential creation options
* `authentry_request_options`: modify WebAuthn authentication request options
* `authentry_redirect_url`: modify the post-login redirect URL
* `authentry_button_html`: modify the rendered login button HTML
* `authentry_register_shortcode_html`: modify the rendered `[authentry_register]` HTML
* `authentry_manage_shortcode_html`: modify the rendered `[authentry_manage]` HTML
* `authentry_manage_heading`: modify the section heading on the management UI
* `authentry_render_manage_args`: adjust args before `authentry_render_manage` output
* `authentry_render_button_args`: adjust args before `authentry_render_button` output
* `authentry_login_username_selectors`: CSS selectors for username/email fields on custom login forms
* `authentry_user_has_passkey`: filter whether a user has at least one registered passkey
* `authentry_show_passkey_reminder`: control the built-in passkey setup reminder notice
* `authentry_passkey_reminder_profile_url`: change the profile URL linked from the built-in reminder
* `authentry_authenticate_user`: extra login policy after a valid passkey assertion (`WP_User` or `WP_Error`)
* `authentry_passkey_satisfies_2fa`: whether a passkey login satisfies compatible 2FA plugins (default true)
* `authentry_client_ip`: override the resolved client IP used for rate limiting
* `authentry_rate_limit`: adjust rate-limit max / window per bucket
* `authentry_allowed_origins`: exact-match list of allowed WebAuthn origins
* `authentry_can_manage_user_passkeys`: whether the current user may manage another user's passkeys
* `authentry_aaguid_catalog`: the AAGUID to provider name list used to name new passkeys
* `authentry_debug_log`: enable or disable gated debug logging (`authentry_log`)

**User meta**

* `authentry_has_passkey`: `1` when the user has at least one passkey, otherwise `0` (kept in sync automatically)

**Helper function**

* `authentry_user_has_passkey( $user_id = 0 )`: returns true when the user has registered at least one passkey
* `authentry_render_passkey_reminder( $args )`: echo the built-in reminder in a custom template or panel
* `authentry_get_passkey_reminder_html( $args )`: return the reminder HTML as a string
* `authentry_log( $message, $context = [] )`: gated debug log helper (no secrets)

### Actions

* `authentry_enqueue_public_assets`: enqueue public CSS/JS (useful when output is built late)
* `authentry_before_manage_passkeys` / `authentry_after_manage_passkeys`: fires before/after the management UI block
* `authentry_before_render_login_button`: fires before sign-in button HTML is echoed in custom templates
* `authentry_after_render_login_button`: fires after sign-in button HTML is echoed in custom templates
* `authentry_passkey_registered`: after a credential is stored (`$credential_db_id`, `$user_id`, `$info`)
* `authentry_passkey_renamed`: after a rename (`$credential_db_id`, `$user_id`, `$new_name`, `$actor_id`)
* `authentry_passkey_deleted`: after a delete (`$credential_db_id`, `$user_id`, `$actor_id`)
* `authentry_login_success`: after a successful passkey login (`$user`, `$credential_db_id`)
* `authentry_login_failed`: when a passkey login attempt fails (`$reason_code`, `$user_id`, `$context`)
* `authentry_rate_limited`: when a client hits a rate limit (`$bucket`, `$ip`)

== Installation ==

1. Upload the `authentry` folder to `/wp-content/plugins/`.
2. Activate the plugin via the **Plugins** menu in WordPress.
3. Go to **Authentry** in the WordPress admin sidebar and configure your settings.
4. Your site **must be served over HTTPS**. WebAuthn requires a secure context. This is a strict browser-level requirement and cannot be overridden.

== Frequently Asked Questions ==

= ❓ What is a passkey? =

A passkey is a modern replacement for passwords. It is a cryptographic key pair created on the user's phone, computer, or security key and unlocked with Face ID, a fingerprint, Windows Hello, or a device PIN. The site only stores the public key, so there is no password to guess, leak, or phish. Passkeys sync across devices through iCloud Keychain, Google Password Manager, and other password managers.

= 💸 Is Authentry free? =

Yes. Authentry is 100% free and open source (GPL). There is no Pro version, no account to create, and no feature is locked.

= 🔒 Does Authentry require HTTPS? =

Yes. The WebAuthn standard requires a secure context (HTTPS). Authentry will not work on HTTP sites. This is a browser-level security requirement and cannot be overridden.

= 🔑 Will this remove the password login form? =

No. By default, the passkey button is added alongside the existing login form. Users can still log in with their username and password. You can optionally configure Authentry to replace the password field entirely.

= 👤 Can users log in without entering a username? =

Yes. Enable **"Enable usernameless passkey login"** in settings to allow discoverable-credential login where the authenticator and browser support it. If account discovery isn't available on a device, Authentry automatically falls back to the standard username/email + passkey flow.

= 📱 Which authenticators are supported? =

Any FIDO2-compatible authenticator works, including:

* **Platform authenticators:** Touch ID, Face ID, Windows Hello, Android fingerprint
* **Roaming authenticators:** YubiKey, Google Titan Key, and similar hardware security keys

= 👆 Does this support Face ID and fingerprint login? =

Yes. On compatible devices and browsers, users can authenticate using Face ID, Touch ID, Android fingerprint, or Windows Hello, all through the standard WebAuthn passkey flow.

= 💡 Why offer passkey login to subscribers and customers? =

Most people already trust biometrics to unlock their phone. Passkeys use the same built-in device security, so signing into your site feels as natural as unlocking a screen: one touch or one glance instead of typing a password. Less friction at checkout, in member areas, and on return visits, all while staying fully phishing-resistant.

= 🔢 How many passkeys can a user register? =

The default limit is **5 passkeys per user**. You can adjust this (from 1 to 20) under **Authentry > Security**.

= 🛒 Is Authentry compatible with WooCommerce? =

Yes. Authentry adds passkey buttons to WooCommerce login and registration forms, and can display passkey management in My Account (toggle **Show passkeys in WooCommerce My Account** under **Authentry > General**).

You can choose between:

* **Separate menu item (endpoint):** a dedicated Security Keys tab
* **Inside Account details (edit profile):** passkeys embedded on the account settings screen

WooCommerce-specific options only appear when WooCommerce is active.

= ✨ Why does my browser suggest a passkey in the username field? =

When **Authentry > General > Suggest passkeys in the username field** and usernameless login are both on, browsers that support it list your saved passkeys in the autofill menu of the username field. Picking one signs you in without clicking the button. Turn the setting off if you do not want the suggestions.

= 🧾 How do I show passkey login at checkout? =

Turn on WooCommerce's own option that lets customers log in during checkout (**WooCommerce > Settings > Accounts & Privacy**), and keep **Authentry > General > Enable on WooCommerce checkout** on. Guests then see the passkey button on both the block and the classic checkout, and return to checkout with their cart after signing in. Guest checkout keeps working.

= 🛡️ Is it safe? How is replay attack protection handled? =

Each authentication uses a cryptographically random 32-byte challenge stored as a single-use transient. The challenge is bound to the visitor's browser with a secure HttpOnly cookie and is deleted immediately after verification.

Sign counts are tracked per credential. If the received count is not strictly greater than the stored count, authentication is rejected, indicating a possible cloned authenticator. All signatures are cryptographically verified using OpenSSL.

= 💾 Where are passkeys stored? =

Passkey public keys are stored in a custom database table (`{prefix}authentry_credentials`). The **private key never leaves the user's device**. Only the public key is ever sent to your server.

= 🌐 Can I use Authentry on a WordPress Multisite network? =

Authentry is compatible with WordPress Multisite but operates on a **per-site basis**. Each site in the network maintains its own credential table and settings.

= ⚡ Does it work with caching plugins? =

Yes. The REST API endpoints used by Authentry bypass full-page caching automatically (they return JSON, not HTML). No special configuration is required for most caching plugins.

= 📵 What happens if a user loses their device? =

The user can still log in with their password (if they remember it), then remove the lost device's passkey from their profile. Administrators can rename or delete a single passkey, or use **Remove all passkeys**, directly from the user's profile in WP Admin.

= 🔐 Does a passkey bypass my 2FA plugin? =

A successful passkey login already proves possession of the device (and a PIN, fingerprint or face check when required), so it is phishing-resistant multi-factor on its own. By default Authentry treats it as satisfying **Two Factor** and **WP 2FA**. To keep the 2FA step after a passkey login, return `false` from the `authentry_passkey_satisfies_2fa` filter. Wordfence Login Security and other 2FA plugins that hook into login differently may still ask for their own code or block the passkey login.

= 🚫 A security, CAPTCHA, or approval plugin blocks passkey login =

Authentry runs the standard WordPress login checks before signing anyone in, so lockouts, banned users, and "pending approval" accounts from other plugins are respected. Some CAPTCHA plugins expect a CAPTCHA answer on every login and may block passkey sign-ins. If that happens, turn off **Authentry > Security > Respect lockouts and account approval from other plugins**, or exclude the Authentry REST routes in the CAPTCHA plugin.

= 🕵️ Why does the browser ask for a passkey when I typed a username that has none? =

So that attackers cannot use the login form to find out which usernames or emails exist on your site. Unknown accounts get the same passkey prompt as real ones, and the sign-in then fails with a generic message. To show specific messages instead (for example "No passkey is registered for this account"), enable **Authentry > Security > Detailed login error messages**.

= ☁️ My site is behind Cloudflare or a load balancer =

Set **Authentry > Advanced > Client IP source** to match your setup (Cloudflare, or `X-Forwarded-For` / `X-Real-IP` with your proxy listed under trusted proxies). Authentry only trusts those headers when the request really comes from Cloudflare or a trusted proxy, so spoofed headers are ignored. On update, Cloudflare is detected automatically when possible, and an admin notice appears on Authentry screens if a proxy is detected but not configured.

= 🎨 I use a custom login page. How do I add passkey login? =

Place `[authentry_button]` on your custom login page, or call `do_action( 'authentry_render_button' );` in your login template.

Disable **Enable on WordPress login form** under **Authentry > General** if you don't use `wp-login.php`. See the **Custom Login Pages** section above for full details on username fields, redirects, and enrollment using `[authentry_register]`.

== Screenshots ==

1. WooCommerce My Account login and registration forms with the passkey login button.
2. WordPress login page (wp-login.php) with the "Sign in with Passkey" button.
3. WordPress registration form: create an account with a passkey.
4. Passwordless login with Face ID / Windows Hello biometric authentication.
5. WooCommerce My Account "Security Keys" tab to manage passkeys.
6. Passkey management inside WooCommerce Account details.
7. WordPress user profile: view, rename, and delete passkeys.
8. Authentry General settings.
9. Authentry Appearance settings: button text, style, and colors.
10. Authentry Security settings: user verification, rate limiting, and login policy.
11. Authentry Advanced settings: RP ID, client IP source, and trusted proxies.
12. Authentry Integration tab: shortcodes, hooks, and REST API reference.


== Changelog ==

= 1.3.0 =
**New**

* Passkey suggestions in the username field (autofill), on by default when usernameless login is on. New setting under General.
* Passkey sign-in at WooCommerce checkout, block and classic, shown to guests when WooCommerce allows login during checkout. New setting under General.
* New passkeys are named automatically after the provider or device; the browser name dialog was removed.
* The passkey list shows "Synced", "This device only" or "Security key" badges, the provider name after a rename, and relative dates.
* New setting: General > Keep users signed in after passkey login (follow the "Remember Me" checkbox, always, or never).

**Fixes**

* "Remember me" was ignored for passkey logins.
* The `redirect` attribute of the button (`[authentry_button]` and `authentry_render_button`) was ignored.
* The rename field was missing from `[authentry_manage]`, so passkeys could not be renamed there.

**Developers**

* New filter: `authentry_aaguid_catalog`.
* `/auth/verify` accepts `remember` and `redirect_to`; `Authentry.authenticate()` accepts a second `{ remember, redirect }` argument.
* `/auth/challenge` accepts `mode: conditional`, which has its own rate limit.
* `GET /credentials` also returns `transports`, `backup_eligible`, `synced` and `attachment`.
* Database upgrade: four new columns store passkey transports, backup flags and attachment.

= 1.2.0 =
**Security**

* Passkey login now runs the standard WordPress login checks, so lockouts, banned or spam users, and accounts pending approval from other plugins are respected. New setting: Security > Respect lockouts and account approval from other plugins (on by default).
* Failed passkey attempts on a known account are reported to `wp_login_failed`, so lockout plugins count them.
* A passkey login satisfies Two Factor and WP 2FA instead of breaking on their second step.
* Login challenges are bound to the browser with an HttpOnly, SameSite=Strict cookie (prevents login CSRF and challenge theft).
* Client IP detection no longer trusts proxy headers blindly. New Advanced settings: Client IP source (direct, Cloudflare, X-Forwarded-For, X-Real-IP) and Trusted proxies. Cloudflare is detected automatically on update when possible.
* New fixed-window rate limiter with separate limits per endpoint, adjustable max requests and window, and a `Retry-After` header.
* Sign-in errors no longer reveal whether a username or email exists. New setting: Security > Detailed login error messages (off by default).
* New setting: Security > User verification (Preferred or Required). When Required, a PIN, fingerprint or face check is enforced on the server.
* Stricter WebAuthn checks: the assertion `userHandle` must match the account, origins are matched against both the site and home URL, and invalid RP IDs are rejected on save.
* Debug logging only runs when `WP_DEBUG_LOG` is on and never writes secrets.

**Fixes**

* Passkeys created on the WordPress or WooCommerce registration form are now linked to the account correctly. Existing ones are repaired automatically the next time the user signs in.
* WebAuthn creation and request options now come from the server, and a device that already has a passkey for the account can't register a second one.
* Administrators can view, rename, delete, or remove all passkeys on another user's profile. The "Add passkey" button only shows on your own profile.
* Renaming rejects empty names and caps names at 100 characters.
* The Challenge expiry field minimum now matches the saved value (60 seconds).
* Plugin updates now run an upgrade routine, so new settings get safe defaults without reactivating.
* Uninstall with "Remove all data" also removes Authentry user meta.

**Developers**

* New filters: `authentry_authenticate_user`, `authentry_passkey_satisfies_2fa`, `authentry_client_ip`, `authentry_rate_limit`, `authentry_allowed_origins`, `authentry_can_manage_user_passkeys`, `authentry_debug_log`.
* New actions: `authentry_passkey_registered`, `authentry_passkey_renamed`, `authentry_passkey_deleted`, `authentry_login_success`, `authentry_login_failed`, `authentry_rate_limited`.
* New REST route: `DELETE /wp-json/authentry/v1/credentials?user_id=` (remove all passkeys for a user). The credential list, rename, and delete routes accept an optional `user_id` for administrators.
* New helper: `authentry_log()`.

= 1.1.1 =
* Fixed password field staying disabled (greyed out and non-editable) after clicking “Use password instead” when Button position is set to “Replace password field”.

= 1.1.0 =
* Added optional passkey setup reminder notices for users without a registered passkey (Authentry > General).
* Added `authentry_user_has_passkey()` helper, `authentry_user_has_passkey` filter, and `authentry_has_passkey` user meta for custom integrations.
* Added `authentry_render_passkey_reminder` action and helper functions for custom account panels.
* WooCommerce reminder displays inside My Account(if enable in setting).
* Admin can choose whether the reminder stays visible until a passkey is added, or reappears after a configurable number of days once dismissed.

= 1.0.0 =
* Initial release.

== Upgrade Notice ==

= 1.3.0 =
Passkey suggestions in the username field, passkey sign-in at checkout, automatic passkey names, and fixes for "Remember me" and the button redirect attribute. Adds four database columns.

= 1.2.0 =
Security release, recommended for all sites. Passkey login now respects lockouts and approval plugins. If your site is behind Cloudflare or a proxy, check Authentry > Advanced > Client IP source.

= 1.1.0 =
Optional passkey setup reminders and developer helpers for detecting users without passkeys. Enable under Authentry > General when you are ready.

= 1.0.0 =
Welcome to Authentry! Please ensure your site is served over HTTPS before activating the plugin.