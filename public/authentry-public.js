/**
 * Authentry — Public JavaScript (WebAuthn API)
 *
 * Self-contained IIFE.
 *
 * @package Authentry
 * @since   1.0.0
 * @author  Hossein <hi@hossein.uk>
 */
( function () {
	'use strict';

	/**
	 * Core Authentry namespace object.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 */
	const Authentry = {

		/**
		 * Check whether WebAuthn ceremonies can run in this browser and origin.
		 *
		 * Uses the Credential Management API plus {@link PublicKeyCredential}. Avoid using
		 * {@link PublicKeyCredential#isUserVerifyingPlatformAuthenticatorAvailable|isUserVerifyingPlatformAuthenticatorAvailable}
		 * as a support gate: it only reports a built-in platform authenticator (Windows Hello, Touch ID, etc.).
		 * Firefox and other engines may resolve that to false while USB security keys, phones, and
		 * cross-device passkeys still work via {@link CredentialsContainer#create|navigator.credentials.create}.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {Promise<boolean>} Resolves to true when the page is a secure context and core APIs exist.
		 */
		isSupported: async function () {
			// Block non-secure origins when the browser exposes the flag (HTTPS or http://localhost).
			if ( typeof window.isSecureContext !== 'undefined' && ! window.isSecureContext ) {
				return false;
			}
			// Require the WebAuthn constructor and both create/get for registration and login flows.
			if (
				typeof window.PublicKeyCredential === 'undefined' ||
				typeof navigator.credentials === 'undefined' ||
				typeof navigator.credentials.create !== 'function' ||
				typeof navigator.credentials.get !== 'function'
			) {
				return false;
			}
			return true;
		},

		/**
		 * Decode a base64url string to an ArrayBuffer.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {string} base64url - base64url-encoded string.
		 * @returns {ArrayBuffer} Decoded binary data.
		 */
		base64urlToBuffer: function ( base64url ) {
			// Replace base64url chars with base64 chars.
			let base64 = base64url.replace( /-/g, '+' ).replace( /_/g, '/' );

			// Add padding.
			const remainder = base64.length % 4;
			if ( remainder === 2 ) {
				base64 += '==';
			} else if ( remainder === 3 ) {
				base64 += '=';
			}

			const binary = atob( base64 );
			const bytes  = new Uint8Array( binary.length );
			for ( let i = 0; i < binary.length; i++ ) {
				bytes[ i ] = binary.charCodeAt( i );
			}
			return bytes.buffer;
		},

		/**
		 * Encode an ArrayBuffer (or Uint8Array) to a base64url string.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {ArrayBuffer|Uint8Array} buffer - Binary data.
		 * @returns {string} base64url-encoded string.
		 */
		bufferToBase64url: function ( buffer ) {
			const bytes  = new Uint8Array( buffer );
			let   binary = '';
			for ( let i = 0; i < bytes.byteLength; i++ ) {
				binary += String.fromCharCode( bytes[ i ] );
			}
			return btoa( binary )
				.replace( /\+/g, '-' )
				.replace( /\//g, '_' )
				.replace( /=+$/, '' );
		},

		/**
		 * Build WebAuthn create() options from a server challenge response.
		 *
		 * Falls back to legacy hardcoded values when keys are missing (cached JS / custom integrations).
		 *
		 * @since   1.2.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {object} challengeData Server challenge payload.
		 * @param   {ArrayBuffer} userIdBuffer Encoded user handle.
		 * @returns {object} PublicKeyCredentialCreationOptions.
		 */
		_buildCreateOptions: function ( challengeData, userIdBuffer ) {
			const excludeCredentials = ( challengeData.excludeCredentials || [] ).map( function ( cred ) {
				const descriptor = {
					id:   Authentry.base64urlToBuffer( cred.id ),
					type: cred.type || 'public-key',
				};
				if ( Array.isArray( cred.transports ) && cred.transports.length ) {
					descriptor.transports = cred.transports;
				}
				return descriptor;
			} );

			const authenticatorSelection = challengeData.authenticatorSelection || {
				userVerification: 'preferred',
				residentKey:      'preferred',
				requireResidentKey: false,
			};

			return {
				rp: {
					id:   challengeData.rp_id,
					name: challengeData.rp_name,
				},
				user: {
					id:          userIdBuffer,
					name:        challengeData.user.name,
					displayName: challengeData.user.displayName,
				},
				challenge: Authentry.base64urlToBuffer( challengeData.challenge ),
				pubKeyCredParams: challengeData.pubKeyCredParams || [
					{ alg: -7, type: 'public-key' },
					{ alg: -257, type: 'public-key' },
				],
				timeout: challengeData.timeout,
				attestation: challengeData.attestation || 'none',
				authenticatorSelection: authenticatorSelection,
				excludeCredentials: excludeCredentials,
			};
		},

		/**
		 * Append a query parameter to a REST URL (works with pretty and plain permalinks).
		 *
		 * Plain permalinks produce `?rest_route=/authentry/v1/...`, so a second `?` would break the route.
		 *
		 * @since   1.2.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {string} url   - Base URL.
		 * @param   {string} key   - Query parameter name.
		 * @param   {string} value - Query parameter value.
		 * @returns {string} URL with the parameter appended.
		 */
		_withQueryArg: function ( url, key, value ) {
			const sep = url.indexOf( '?' ) === -1 ? '?' : '&';
			return url + sep + encodeURIComponent( key ) + '=' + encodeURIComponent( String( value ) );
		},

		/**
		 * Perform a JSON fetch request.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {string} url    - Endpoint URL.
		 * @param   {string} method - HTTP method.
		 * @param   {object} body   - Request body (will be JSON-encoded).
		 * @returns {Promise<object>} Parsed JSON response.
		 */
		apiFetch: async function ( url, method, body ) {
			const nonce = ( typeof authentryData !== 'undefined' ) ? authentryData.nonce : '';

			const response = await fetch( url, {
				method:  method || 'POST',
				headers: {
					'Content-Type': 'application/json',
					'X-WP-Nonce':   nonce,
				},
				credentials: 'same-origin',
				body:        body ? JSON.stringify( body ) : undefined,
			} );

			const data = await response.json();

			if ( ! response.ok ) {
				const message = data.message || data.data?.message || 'Request failed';
				const error = new Error( message );
				error.code = data.code || data?.data?.code || '';
				throw error;
			}

			return data;
		},

		/**
		 * Register a new passkey for the currently logged-in user.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {string} deviceName - Human-readable device label.
		 * @returns {Promise<object>} Server response with credential_id and device_name.
		 */
		register: async function ( deviceName ) {
			const apiUrl = ( typeof authentryData !== 'undefined' ) ? authentryData.apiUrl : '/wp-json/authentry/v1';

			// Step 1: Get challenge from server.
			const challengeData = await Authentry.apiFetch( apiUrl + '/register/challenge', 'POST', {} );

			// WebAuthn user handle: numeric WP user id (legacy) or base64url random bytes (signup challenge).
			const userIdEncoding = challengeData.user_id_encoding || '';
			const userIdBuffer   = userIdEncoding === 'base64url'
				? Authentry.base64urlToBuffer( challengeData.user.id )
				: Authentry.base64urlToBuffer(
					btoa( String( challengeData.user.id ) ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=+$/, '' )
				);

			// Build PublicKeyCredentialCreationOptions from server (fallback for older cached JS/integrations).
			const createOptions = Authentry._buildCreateOptions( challengeData, userIdBuffer );

			// Step 2: Create credential via browser API.
			await Authentry._stopConditional();
			let credential;
			try {
				credential = await navigator.credentials.create( { publicKey: createOptions } );
			} catch ( err ) {
				Authentry._resumeConditional();
				// Surface a clear message when the user dismisses the device prompt.
				if ( Authentry._isUserCancellation( err ) ) {
					throw new Error( Authentry._cancelledMessage() );
				}
				if ( err && ( err.name === 'InvalidStateError' || err.code === 11 ) ) {
					const i18nLocal = ( typeof authentryData !== 'undefined' ) ? authentryData.i18n : {};
					throw new Error( i18nLocal.alreadyHasPasskey || 'This device already has a passkey for your account.' );
				}
				throw new Error( err.message || 'Passkey creation cancelled or failed.' );
			}

			if ( ! credential ) {
				throw new Error( 'No credential returned from authenticator.' );
			}

			// Step 3: Serialize credential for server verification.
			const credentialData = {
				id:    credential.id,
				rawId: Authentry.bufferToBase64url( credential.rawId ),
				type:  credential.type,
				authenticatorAttachment: credential.authenticatorAttachment || '',
				response: {
					clientDataJSON:    Authentry.bufferToBase64url( credential.response.clientDataJSON ),
					attestationObject: Authentry.bufferToBase64url( credential.response.attestationObject ),
					transports:        ( typeof credential.response.getTransports === 'function' ) ? credential.response.getTransports() : [],
				},
			};

			// Step 4: Send to server for verification.
			const result = await Authentry.apiFetch( apiUrl + '/register/verify', 'POST', {
				credential:    credentialData,
				device_name:   deviceName || '',
				session_token: challengeData.session_token,
			} ).catch( function ( err ) {
				Authentry._resumeConditional();
				throw err;
			} );

			return result;
		},

		/**
		 * Create a passkey on the core WordPress or WooCommerce registration screen (before the account exists).
		 *
		 * Fetches an anonymous challenge, runs {@link navigator.credentials.create}, then writes
		 * serialized data into hidden fields submitted with the registration form. The server
		 * verifies and stores the credential in {@see Authentry_Register::handle_user_register()}.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {Promise<void>} Resolves when hidden fields are populated.
		 */
		registerSignupForWpRegisterForm: async function () {
			const apiUrl = ( typeof authentryData !== 'undefined' ) ? authentryData.apiUrl : '/wp-json/authentry/v1';
			const i18n   = ( typeof authentryData !== 'undefined' ) ? authentryData.i18n : {};

			// Prefer core register fields; fall back to WooCommerce My Account registration (`form-login.php`).
			const userLoginEl = document.getElementById( 'user_login' ) || document.getElementById( 'reg_username' );
			const userEmailEl = document.getElementById( 'user_email' ) || document.getElementById( 'reg_email' );
			const loginVal    = userLoginEl && userLoginEl.value ? String( userLoginEl.value ).trim() : '';
			const emailVal    = userEmailEl && userEmailEl.value ? String( userEmailEl.value ).trim() : '';
			const emailLocal  = emailVal && emailVal.indexOf( '@' ) > 0 ? emailVal.split( '@' )[ 0 ] : '';
			const provisionalLogin   = loginVal;
			const provisionalDisplay = loginVal || emailLocal || emailVal || 'user';

			const challengeData = await Authentry.apiFetch( apiUrl + '/register/signup-challenge', 'POST', {
				provisional_login:   provisionalLogin,
				provisional_display: provisionalDisplay,
			} );

			const userIdEncoding = challengeData.user_id_encoding || '';
			const userIdBuffer   = userIdEncoding === 'base64url'
				? Authentry.base64urlToBuffer( challengeData.user.id )
				: Authentry.base64urlToBuffer(
					btoa( String( challengeData.user.id ) ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=+$/, '' )
				);

			const createOptions = Authentry._buildCreateOptions( challengeData, userIdBuffer );

			await Authentry._stopConditional();
			let credential;
			try {
				credential = await navigator.credentials.create( { publicKey: createOptions } );
			} catch ( err ) {
				Authentry._resumeConditional();
				// Surface a clear message when the user dismisses the device prompt.
				if ( Authentry._isUserCancellation( err ) ) {
					throw new Error( Authentry._cancelledMessage() );
				}
				if ( err && ( err.name === 'InvalidStateError' || err.code === 11 ) ) {
					throw new Error( i18n.alreadyHasPasskey || 'This device already has a passkey for your account.' );
				}
				throw new Error( err.message || 'Passkey creation cancelled or failed.' );
			}

			if ( ! credential ) {
				throw new Error( 'No credential returned from authenticator.' );
			}

			const credentialData = {
				id:    credential.id,
				rawId: Authentry.bufferToBase64url( credential.rawId ),
				type:  credential.type,
				authenticatorAttachment: credential.authenticatorAttachment || '',
				response: {
					clientDataJSON:    Authentry.bufferToBase64url( credential.response.clientDataJSON ),
					attestationObject: Authentry.bufferToBase64url( credential.response.attestationObject ),
					transports:        ( typeof credential.response.getTransports === 'function' ) ? credential.response.getTransports() : [],
				},
			};

			const jsonField   = document.getElementById( 'authentry_signup_credential_json' );
			const tokenField  = document.getElementById( 'authentry_signup_session_token' );
			const deviceField = document.getElementById( 'authentry_signup_device_name' );

			if ( jsonField ) {
				jsonField.value = JSON.stringify( credentialData );
			}
			if ( tokenField ) {
				tokenField.value = challengeData.session_token;
			}
			if ( deviceField ) {
				// Empty: the server names the passkey.
				deviceField.value = '';
			}
		},

		/**
		 * Initialise optional passkey registration on wp-login.php?action=register or WooCommerce register form.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {void}
		 */
		initWpRegisterSignupPasskey: function () {
			const root = document.getElementById( 'authentry-register-ui' );
			const btn  = document.getElementById( 'authentry-signup-register-btn' );
			if ( ! root || ! btn ) {
				return;
			}

			const statusWrap = document.getElementById( 'authentry-signup-status' );
			const i18n       = ( typeof authentryData !== 'undefined' ) ? authentryData.i18n : {};

			Authentry.isSupported().then( function ( supported ) {
				if ( ! supported ) {
					btn.disabled = true;
					btn.setAttribute( 'aria-disabled', 'true' );
					if ( statusWrap ) {
						Authentry.showMessage( statusWrap, 'error', i18n.notSupported || 'Passkeys are not supported in this browser.' );
					}
					return;
				}

				btn.addEventListener( 'click', async function () {
					Authentry._setButtonLoading( btn, true );
					if ( statusWrap ) {
						Authentry.showMessage( statusWrap, 'loading', i18n.registering || 'Follow your device prompt…' );
					}

					try {
						await Authentry.registerSignupForWpRegisterForm();
						if ( statusWrap ) {
							Authentry.showMessage(
								statusWrap,
								'success',
								i18n.signupPasskeyReady || 'Passkey ready. Submit the form to finish creating your account.'
							);
						}
					} catch ( err ) {
						if ( statusWrap ) {
							Authentry.showMessage( statusWrap, 'error', err.message || ( i18n.registerError || 'Registration failed.' ) );
						}
					} finally {
						Authentry._setButtonLoading( btn, false );
					}
				} );
			} );
		},

		/**
		 * Authenticate using an existing passkey.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {string} usernameOrEmail - The user's login or email (optional in usernameless mode).
		 * @param   {object} [options]       - { remember: boolean, redirect: string }.
		 * @returns {Promise<object>} Server response with redirect_url.
		 */
		authenticate: async function ( usernameOrEmail, options ) {
			options = options || {};

			// The browser allows only one pending request; end username-field suggestions first.
			await Authentry._stopConditional();
			const apiUrl = ( typeof authentryData !== 'undefined' ) ? authentryData.apiUrl : '/wp-json/authentry/v1';
			const payload = {};

			// Send an explicit username only when provided; empty payload enables usernameless challenge flow.
			if ( usernameOrEmail && usernameOrEmail.trim() ) {
				payload.username_or_email = usernameOrEmail.trim();
			}

			// Step 1: Get challenge from server.
			const challengeData = await Authentry.apiFetch( apiUrl + '/auth/challenge', 'POST', payload );

			// Build allowCredentials list.
			const allowCredentials = ( challengeData.allowCredentials || [] ).map( function ( cred ) {
				return {
					id:   Authentry.base64urlToBuffer( cred.id ),
					type: 'public-key',
				};
			} );

			// Build PublicKeyCredentialRequestOptions from server with safe fallbacks.
			const requestOptions = {
				challenge:        Authentry.base64urlToBuffer( challengeData.challenge ),
				timeout:          challengeData.timeout,
				userVerification: challengeData.userVerification || 'preferred',
				rpId:             challengeData.rp_id,
			};
			if ( allowCredentials.length ) {
				requestOptions.allowCredentials = allowCredentials;
			}

			// Step 2: Get assertion via browser API.
			let assertion;
			try {
				assertion = await navigator.credentials.get( { publicKey: requestOptions } );
			} catch ( err ) {
				// Surface a clear message when the user dismisses the passkey picker.
				if ( Authentry._isUserCancellation( err ) ) {
					throw new Error( Authentry._cancelledMessage() );
				}
				throw new Error( err.message || 'Passkey authentication cancelled or failed.' );
			}

			if ( ! assertion ) {
				throw new Error( 'No assertion returned from authenticator.' );
			}

			// Steps 3-5: serialize, verify on the server, redirect.
			return await Authentry._verifyAndRedirect( assertion, challengeData.session_token, options );
		},

		/**
		 * Serialize a WebAuthn assertion for the server.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {PublicKeyCredential} assertion Result of navigator.credentials.get().
		 * @returns {object}                        JSON-safe credential data.
		 */
		_serializeAssertion: function ( assertion ) {
			const userHandle = assertion.response.userHandle
				? Authentry.bufferToBase64url( assertion.response.userHandle )
				: null;

			return {
				id:    assertion.id,
				rawId: Authentry.bufferToBase64url( assertion.rawId ),
				type:  assertion.type,
				response: {
					clientDataJSON:    Authentry.bufferToBase64url( assertion.response.clientDataJSON ),
					authenticatorData: Authentry.bufferToBase64url( assertion.response.authenticatorData ),
					signature:         Authentry.bufferToBase64url( assertion.response.signature ),
					userHandle:        userHandle,
				},
			};
		},

		/**
		 * Verify an assertion on the server and follow the returned redirect.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {PublicKeyCredential} assertion    Browser assertion.
		 * @param   {string}              sessionToken Challenge session token.
		 * @param   {object}              options      { remember: boolean, redirect: string }.
		 * @returns {Promise<object>}                  Server response with redirect_url.
		 */
		_verifyAndRedirect: async function ( assertion, sessionToken, options ) {
			const apiUrl = ( typeof authentryData !== 'undefined' ) ? authentryData.apiUrl : '/wp-json/authentry/v1';

			const verifyPayload = {
				credential:    Authentry._serializeAssertion( assertion ),
				session_token: sessionToken,
				remember:      !! options.remember,
			};
			// Only a request: the server validates it and returns the URL to navigate to.
			if ( options.redirect ) {
				verifyPayload.redirect_to = String( options.redirect );
			}
			const result = await Authentry.apiFetch( apiUrl + '/auth/verify', 'POST', verifyPayload );

			if ( result.success && result.redirect_url ) {
				window.location.href = result.redirect_url;
			}

			return result;
		},

		/**
		 * Show a message (loading, success, or error) inside a container element.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {HTMLElement} container - The DOM element to inject the message into.
		 * @param   {'loading'|'success'|'error'} type - Message type.
		 * @param   {string} message - The message text.
		 * @returns {void}
		 */
		showMessage: function ( container, type, message ) {
			if ( ! container ) {
				return;
			}

			// Remove any existing message.
			const existing = container.querySelector( '.authentry-message' );
			if ( existing ) {
				existing.remove();
			}

			const el = document.createElement( 'div' );
			el.className = 'authentry-message authentry-message--' + type;
			el.setAttribute( 'role', 'alert' );

			if ( type === 'loading' ) {
				el.innerHTML = '<span class="authentry-msg-spinner" aria-hidden="true"></span><span>' + Authentry._escapeHtml( message ) + '</span>';
			} else if ( type === 'success' ) {
				el.innerHTML = '<span class="authentry-msg-icon authentry-msg-icon--success" aria-hidden="true">✓</span><span>' + Authentry._escapeHtml( message ) + '</span>';
			} else {
				el.innerHTML = '<span class="authentry-msg-icon authentry-msg-icon--error" aria-hidden="true">✕</span><span>' + Authentry._formatMessageHtml( message ) + '</span>';
			}

			container.appendChild( el );

			// Auto-remove success and error messages after 7 seconds.
			if ( type === 'success' || type === 'error' ) {
				setTimeout( function () {
					if ( el.parentNode ) {
						el.parentNode.removeChild( el );
					}
				}, 8000 );
			}
		},

		/**
		 * Escape HTML special characters to prevent XSS.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {string} str - Raw string.
		 * @returns {string} HTML-escaped string.
		 */
		_escapeHtml: function ( str ) {
			const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' };
			return String( str ).replace( /[&<>"']/g, function ( m ) { return map[ m ]; } );
		},

		/**
		 * Render plugin status text, allowing only <strong> from server messages (XSS-safe).
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {string} message - Message from the REST API (may include <strong>).
		 * @returns {string}          HTML safe for insertion into a message span.
		 */
		_formatMessageHtml: function ( message ) {
			return Authentry._escapeHtml( message )
				.replace( /&lt;strong&gt;/gi, '<strong>' )
				.replace( /&lt;\/strong&gt;/gi, '</strong>' );
		},

		/**
		 * Localized “Process cancelled.” string for user-dismissed WebAuthn or prompts.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {string} Cancelled message.
		 */
		_cancelledMessage: function () {
			const i18n = ( typeof authentryData !== 'undefined' ) ? authentryData.i18n : {};
			return i18n.processCancelled || 'Process cancelled.';
		},

		/**
		 * Detect whether an error represents the user cancelling WebAuthn or a prompt.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {Error|DOMException|*} err - Error from credentials API or wrapped Error.
		 * @returns {boolean} True when the flow was cancelled by the user.
		 */
		_isUserCancellation: function ( err ) {
			if ( ! err ) {
				return false;
			}

			const name = err.name || '';
			if ( name === 'NotAllowedError' || name === 'AbortError' ) {
				return true;
			}

			const msg = String( err.message || '' ).toLowerCase();
			if (
				msg.indexOf( 'cancel' ) !== -1 ||
				msg.indexOf( 'not allowed' ) !== -1 ||
				msg.indexOf( 'timed out' ) !== -1
			) {
				return true;
			}

			return msg === Authentry._cancelledMessage().toLowerCase();
		},

		/**
		 * Reset login button state and show the cancelled message.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {HTMLButtonElement}  btn     Sign-in button element.
		 * @param   {HTMLElement|null}   msgWrap Message container for this button.
		 * @returns {void}
		 */
		_handleLoginCancelled: function ( btn, msgWrap ) {
			Authentry._setButtonLoading( btn, false );
			if ( msgWrap ) {
				Authentry.showMessage( msgWrap, 'error', Authentry._cancelledMessage() );
			}
		},

		/**
		 * Set a button's loading state.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {HTMLButtonElement} btn     - The button element.
		 * @param   {boolean}           loading - True to show loading, false to restore.
		 * @returns {void}
		 */
		_setButtonLoading: function ( btn, loading ) {
			if ( ! btn ) return;
			if ( loading ) {
				btn.disabled = true;
				btn.classList.add( 'authentry-btn--loading' );
			} else {
				btn.disabled = false;
				btn.classList.remove( 'authentry-btn--loading' );
			}
		},

		/**
		 * Class applied to root UI blocks when General settings hide passkeys for this visitor.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @type {string}
		 */
		_visitorHiddenClass: 'authentry--visitor-hidden',

		/**
		 * CSS selectors for every root container that should respect visitor device / browser rules.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @type {string[]}
		 */
		_visitorUiRootSelectors: [
			'#authentry-login-wrap',
			'#authentry-wc-login-wrap',
			'.authentry-checkout-banner',
			'#authentry-register-ui',
			'#authentry-profile',
			'[data-authentry-register-shortcode="1"]',
			'.authentry-shortcode-wrap',
		],

		/**
		 * Guess coarse device class from user agent, touch capability, and viewport width.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {'mobile'|'tablet'|'desktop'} One of three buckets used by admin toggles.
		 */
		getVisitorDeviceKind: function () {
			const ua = typeof navigator.userAgent === 'string' ? navigator.userAgent : '';
			const maxTouch = typeof navigator.maxTouchPoints === 'number' ? navigator.maxTouchPoints : 0;
			const width = typeof window.innerWidth === 'number' ? window.innerWidth : 1024;
			const platform = typeof navigator.platform === 'string' ? navigator.platform : '';
			const isIpadOsDesktopUa = /Macintosh/i.test( ua ) && maxTouch > 1 && ! /Chrome|Firefox|Edg/i.test( ua );
			if ( /iPad/i.test( ua ) || isIpadOsDesktopUa ) {
				return 'tablet';
			}
			if ( /Mobi|Android.+Mobile|iPhone|iPod|Windows Phone|BlackBerry|IEMobile|Opera Mini/i.test( ua ) ) {
				return 'mobile';
			}
			if ( /Android(?!.*Mobile)|Tablet|PlayBook|Silk/i.test( ua ) ) {
				return 'tablet';
			}
			if ( width < 576 ) {
				return 'mobile';
			}
			if ( width < 1024 ) {
				return 'tablet';
			}
			if ( 'MacIntel' === platform && maxTouch > 1 ) {
				return 'tablet';
			}
			return 'desktop';
		},

		/**
		 * Map the current engine to one of the four browser families controlled in settings (else "other").
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {'chrome'|'safari'|'edge'|'firefox'|'other'} Browser family key.
		 */
		getVisitorBrowserFamily: function () {
			const ua = typeof navigator.userAgent === 'string' ? navigator.userAgent : '';
			if ( /Edg\//i.test( ua ) || /EdgiOS/i.test( ua ) || /EdgA/i.test( ua ) ) {
				return 'edge';
			}
			if ( /Firefox|FxiOS|Focus/i.test( ua ) ) {
				return 'firefox';
			}
			if ( /Chrome|CriOS|Chromium|OPR\/|SamsungBrowser/i.test( ua ) ) {
				return 'chrome';
			}
			if ( /Safari/i.test( ua ) ) {
				return 'safari';
			}
			return 'other';
		},

		/**
		 * Decide whether visitorRules from PHP allow showing passkey UI for this session.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {object} rules - Booleans from {@link authentryData.visitorRules}.
		 * @returns {boolean}      True when both device and browser toggles allow this visitor.
		 */
		isPasskeyUiAllowedForVisitor: function ( rules ) {
			const device = Authentry.getVisitorDeviceKind();
			const browser = Authentry.getVisitorBrowserFamily();
			const deviceKey = 'device' + device.charAt( 0 ).toUpperCase() + device.slice( 1 );
			if ( ! rules[ deviceKey ] ) {
				return false;
			}
			if ( 'other' === browser ) {
				return true;
			}
			const browserKey = 'browser' + browser.charAt( 0 ).toUpperCase() + browser.slice( 1 );
			if ( ! rules[ browserKey ] ) {
				return false;
			}
			return true;
		},

		/**
		 * Toggle visibility classes on all known passkey UI roots based on admin visitor rules.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {boolean} True when UI should be visible for this visitor.
		 */
		applyVisitorDisplayVisibility: function () {
			const rules = ( typeof authentryData !== 'undefined' && authentryData.visitorRules ) ? authentryData.visitorRules : null;
			const show = ! rules || Authentry.isPasskeyUiAllowedForVisitor( rules );
			const cls = Authentry._visitorHiddenClass;
			Authentry._visitorUiRootSelectors.forEach( function ( selector ) {
				document.querySelectorAll( selector ).forEach( function ( el ) {
					if ( show ) {
						el.classList.remove( cls );
					} else {
						el.classList.add( cls );
					}
				} );
			} );
			return show;
		},

		/**
		 * Move the wp-login.php passkey block to match General → “Button position”.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {void}
		 */
		applyCoreLoginButtonPosition: function () {
			const wrap = document.getElementById( 'authentry-login-wrap' );
			const form = document.getElementById( 'loginform' );
			if ( ! wrap || ! form ) {
				return;
			}
			// Prefer the data attribute printed with the markup (always matches the saved option on this screen).
			const fromDom = wrap.getAttribute( 'data-authentry-button-position' ) || '';
			const fromConfig = ( typeof authentryData !== 'undefined' && authentryData.coreLoginButtonPosition ) ? authentryData.coreLoginButtonPosition : '';
			const pos = fromDom || fromConfig || '';
			if ( ! pos ) {
				return;
			}
			const pwdBlock = form.querySelector( '.user-pass-wrap' );
			const pwdInput = form.querySelector( 'input#user_pass' );
			Authentry._relocateLoginPasskeyBlock( wrap, form, pwdBlock, pwdInput, pos, 'core' );
		},

		/**
		 * Move the WooCommerce My Account login passkey block to the same “Button position” option.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {void}
		 */
		applyWooCommerceLoginButtonPosition: function () {
			const wrap = document.getElementById( 'authentry-wc-login-wrap' );
			const form = document.querySelector( 'form.woocommerce-form-login' );
			if ( ! wrap || ! form ) {
				return;
			}
			const fromDom = wrap.getAttribute( 'data-authentry-button-position' ) || '';
			const fromConfig = ( typeof authentryData !== 'undefined' && authentryData.wcLoginButtonPosition ) ? authentryData.wcLoginButtonPosition : '';
			const pos = fromDom || fromConfig || '';
			if ( ! pos ) {
				return;
			}
			const pwdInput = form.querySelector( 'input#password' );
			const pwdBlock = pwdInput && pwdInput.closest ? pwdInput.closest( 'p' ) : null;
			Authentry._relocateLoginPasskeyBlock( wrap, form, pwdBlock, pwdInput, pos, 'wc' );
		},

		/**
		 * Apply both core and WooCommerce layouts when their forms exist on the page.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {void}
		 */
		applyLoginFormButtonPositions: function () {
			Authentry.applyCoreLoginButtonPosition();
			Authentry.applyWooCommerceLoginButtonPosition();
		},

		/**
		 * Ensure the password field is editable after “Use password instead” in replace mode.
		 *
		 * WordPress core {@see wp-admin/js/user-profile.js} disables #user_pass while its row is
		 * hidden (`display: none`), which leaves the field greyed out and non-interactive after reveal.
		 *
		 * @since   1.1.1
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {HTMLInputElement|null} passwordInput The login password input, if present.
		 * @param   {boolean}               editable      True when password login should accept input.
		 * @returns {void}
		 */
		_setReplaceModePasswordEditable: function ( passwordInput, editable ) {
			// Bail when the form does not expose a password field (custom login markup).
			if ( ! passwordInput ) {
				return;
			}

			if ( editable ) {
				// Undo WordPress core’s disabled state applied to hidden password inputs.
				passwordInput.disabled = false;
				passwordInput.removeAttribute( 'disabled' );
				passwordInput.readOnly = false;
				passwordInput.removeAttribute( 'readonly' );
				passwordInput.setAttribute( 'required', 'required' );
				passwordInput.setAttribute( 'aria-required', 'true' );
				passwordInput.focus();
				return;
			}

			// Passkey-first view: password is hidden so HTML5 validation must not block submit.
			passwordInput.removeAttribute( 'required' );
			passwordInput.removeAttribute( 'aria-required' );
		},

		/**
		 * Shared DOM moves for #loginform and WooCommerce’s default login form.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {HTMLElement}      wrap         Root element wrapping divider, button, and message nodes.
		 * @param   {HTMLFormElement}  form         The login form element.
		 * @param   {HTMLElement|null} passwordBlock Row that contains the password field (hidden in “replace” mode).
		 * @param   {HTMLInputElement|null} passwordInput The password input; required is toggled for HTML5 validation.
		 * @param   {'before'|'after'|'replace'} position Admin-selected layout key.
		 * @param   {'core'|'wc'}    mode         Distinguishes toggle link ids when both forms could theoretically exist.
		 * @returns {void}
		 */
		_relocateLoginPasskeyBlock: function ( wrap, form, passwordBlock, passwordInput, position, mode ) {
			// "After form" moves the block outside its form, so remember which form owns it.
			wrap._authentryForm = form;

			if ( position === 'before' ) {
				wrap.classList.remove( 'authentry-wc-position-after', 'authentry-wc-position-before' );
				if ( 'wc' === mode ) {
					wrap.classList.add( 'authentry-wc-position-before' );
				}
				form.insertBefore( wrap, form.firstChild );
				return;
			}

			if ( position === 'after' ) {
				wrap.classList.remove( 'authentry-wc-position-before' );
				if ( 'wc' === mode ) {
					wrap.classList.add( 'authentry-wc-position-after' );
				}
				if ( form.parentNode ) {
					form.parentNode.insertBefore( wrap, form.nextSibling );
				}
				return;
			}

			if ( position !== 'replace' ) {
				return;
			}

			if ( ! passwordBlock || ! passwordBlock.parentNode ) {
				return;
			}

			passwordBlock.parentNode.insertBefore( wrap, passwordBlock );
			passwordBlock.setAttribute( 'data-authentry-replaced-hidden', '1' );
			passwordBlock.style.display = 'none';

			Authentry._setReplaceModePasswordEditable( passwordInput, false );

			if ( wrap.getAttribute( 'data-authentry-replace-bound' ) === '1' ) {
				return;
			}
			wrap.setAttribute( 'data-authentry-replace-bound', '1' );

			const i18n = ( typeof authentryData !== 'undefined' && authentryData.i18n ) ? authentryData.i18n : {};
			const toggleRow = document.createElement( 'p' );
			toggleRow.className = 'authentry-login-mode-toggle';

			const usePassword = document.createElement( 'a' );
			usePassword.href = '#';
			usePassword.className = 'authentry-use-password-link';
			usePassword.textContent = i18n.usePasswordInstead || 'Use password instead';

			const toggleId = 'authentry-toggle-passkey-' + mode;
			let passkeyToggleRow = null;

			usePassword.addEventListener( 'click', function ( e ) {
				e.preventDefault();
				passwordBlock.removeAttribute( 'data-authentry-replaced-hidden' );
				passwordBlock.style.display = '';
				Authentry._setReplaceModePasswordEditable( passwordInput, true );
				wrap.style.display = 'none';
				if ( ! passkeyToggleRow ) {
					passkeyToggleRow = document.createElement( 'p' );
					passkeyToggleRow.id = toggleId;
					passkeyToggleRow.className = 'authentry-login-mode-toggle';
					const usePasskey = document.createElement( 'a' );
					usePasskey.href = '#';
					usePasskey.textContent = i18n.usePasskeyInstead || 'Use passkey instead';
					usePasskey.addEventListener( 'click', function ( ev ) {
						ev.preventDefault();
						passwordBlock.setAttribute( 'data-authentry-replaced-hidden', '1' );
						passwordBlock.style.display = 'none';
						Authentry._setReplaceModePasswordEditable( passwordInput, false );
						wrap.style.display = '';
						passkeyToggleRow.style.display = 'none';
					} );
					passkeyToggleRow.appendChild( usePasskey );
					passwordBlock.parentNode.insertBefore( passkeyToggleRow, passwordBlock.nextSibling );
				} else {
					passkeyToggleRow.style.display = '';
				}
			} );

			toggleRow.appendChild( usePassword );
			wrap.appendChild( toggleRow );
		},

		/**
		 * Collect every sign-in button root (wp-login, WooCommerce, shortcode, template action).
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {Array<{btn: HTMLButtonElement, msgWrap: HTMLElement|null}>} Pairs to wire.
		 */
		collectLoginButtonTargets: function () {
			const targets = [];

			const coreBtn = document.getElementById( 'authentry-login-btn' );
			const coreMsg = document.getElementById( 'authentry-login-message' );
			if ( coreBtn ) {
				targets.push( { btn: coreBtn, msgWrap: coreMsg } );
			}

			const wcBtn = document.getElementById( 'authentry-wc-login-btn' );
			const wcMsg = document.getElementById( 'authentry-wc-login-message' );
			if ( wcBtn ) {
				targets.push( { btn: wcBtn, msgWrap: wcMsg } );
			}

			document.querySelectorAll( '.authentry-shortcode-wrap' ).forEach( function ( wrap ) {
				const shortcodeBtn = wrap.querySelector( '.authentry-btn' );
				if ( ! shortcodeBtn ) {
					return;
				}
				const shortcodeMsg = wrap.querySelector( '.authentry-shortcode-message' );
				targets.push( { btn: shortcodeBtn, msgWrap: shortcodeMsg } );
			} );

			return targets;
		},

		/**
		 * Find the first username/email input on the page using plugin or theme selectors.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {ParentNode} [root]     Limit the search to this element (default: document).
		 * @returns {HTMLInputElement|null} Matching input, or null.
		 */
		findLoginUsernameInput: function ( root ) {
			const fallback = [
				'#user_login',
				'input[name="username"]',
				'input[name="email"]',
			];
			const selectors = (
				typeof authentryData !== 'undefined' &&
				Array.isArray( authentryData.usernameSelectors ) &&
				authentryData.usernameSelectors.length
			)
				? authentryData.usernameSelectors
				: fallback;

			for ( let i = 0; i < selectors.length; i++ ) {
				const selector = selectors[ i ];
				if ( typeof selector !== 'string' || ! selector.trim() ) {
					continue;
				}
				const el = ( root || document ).querySelector( selector.trim() );
				if ( el ) {
					return el;
				}
			}

			return null;
		},

		/**
		 * The login form a passkey button belongs to, including blocks moved after their form.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {HTMLElement}          el Passkey button.
		 * @returns {HTMLFormElement|null}    Owning form, or null.
		 */
		_ownerForm: function ( el ) {
			const form = el.closest( 'form' );
			if ( form ) {
				return form;
			}
			const wrap = el.closest( '[data-authentry-button-position]' );
			return ( wrap && wrap._authentryForm ) || null;
		},

		/**
		 * Whether "Remember Me" is checked in the login form that belongs to a passkey button.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {HTMLElement} el Passkey button.
		 * @returns {boolean}        False when there is no owning form or no checkbox.
		 */
		_isRememberChecked: function ( el ) {
			const form = Authentry._ownerForm( el );
			const box = form ? form.querySelector( 'input[name="rememberme"]' ) : null;
			return !! ( box && box.checked );
		},

		/**
		 * Attach the WebAuthn sign-in flow to one passkey login button.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {HTMLButtonElement}      btn     Sign-in button element.
		 * @param   {HTMLElement|null}       msgWrap Message container for this button.
		 * @returns {void}
		 */
		bindLoginButton: function ( btn, msgWrap ) {
			const i18n = ( typeof authentryData !== 'undefined' ) ? authentryData.i18n : {};
			const usernamelessEnabled = !! ( ( typeof authentryData !== 'undefined' ) ? authentryData.enableUsernamelessLogin : false );

			if ( btn.dataset.authentryLoginBound === '1' ) {
				return;
			}
			btn.dataset.authentryLoginBound = '1';

			Authentry.isSupported().then( function ( supported ) {
				if ( ! supported ) {
					btn.style.display = 'none';
					const notSupportedEl = document.getElementById( 'authentry-not-supported' );
					if ( notSupportedEl ) {
						notSupportedEl.classList.remove( 'authentry-is-hidden' );
					}
					if ( msgWrap ) {
						Authentry.showMessage( msgWrap, 'error', i18n.notSupported || 'Passkeys not supported in this browser.' );
					}
					return;
				}

				btn.style.display = '';
			} );

			btn.addEventListener( 'click', async function () {
				let usernameOrEmail = '';

				const usernameInput = Authentry.findLoginUsernameInput();

				if ( usernameInput && usernameInput.value.trim() ) {
					usernameOrEmail = usernameInput.value.trim();
				}

				let signedIn = false;

				Authentry._setButtonLoading( btn, true );
				if ( msgWrap ) {
					Authentry.showMessage(
						msgWrap,
						'loading',
						usernamelessEnabled && ! usernameOrEmail
							? ( i18n.usernamelessLoading || 'Authenticating with passkey…' )
							: ( i18n.loading || 'Authenticating…' )
					);
				}

				try {
					// Before anything else talks to the server: two challenges at once break the binding cookie.
					await Authentry._stopConditional();

					if ( usernamelessEnabled && ! usernameOrEmail ) {
						try {
							await Authentry.authenticate( '', { remember: Authentry._isRememberChecked( btn ), redirect: btn.getAttribute( 'data-redirect' ) || '' } );
							signedIn = true;
							if ( msgWrap ) {
								Authentry.showMessage( msgWrap, 'success', i18n.success || 'Success! Redirecting…' );
							}
							return;
						} catch ( usernamelessError ) {
							// User dismissed the passkey picker — do not fall back to username prompt.
							if ( Authentry._isUserCancellation( usernamelessError ) ) {
								throw usernamelessError;
							}
							usernameOrEmail = window.prompt(
								i18n.fallbackToUsername || i18n.enterUsername || 'Enter your username or email:'
							);
							if ( usernameOrEmail === null || ! String( usernameOrEmail ).trim() ) {
								Authentry._handleLoginCancelled( btn, msgWrap );
								return;
							}
							usernameOrEmail = usernameOrEmail.trim();
							if ( usernameInput ) {
								usernameInput.value = usernameOrEmail;
							}
						}
					}

					if ( ! usernameOrEmail ) {
						usernameOrEmail = window.prompt( i18n.enterUsername || 'Enter your username or email:' );
						if ( usernameOrEmail === null || ! String( usernameOrEmail ).trim() ) {
							Authentry._handleLoginCancelled( btn, msgWrap );
							return;
						}
						usernameOrEmail = usernameOrEmail.trim();
						if ( usernameInput ) {
							usernameInput.value = usernameOrEmail;
						}
					}

					await Authentry.authenticate( usernameOrEmail, { remember: Authentry._isRememberChecked( btn ), redirect: btn.getAttribute( 'data-redirect' ) || '' } );
					signedIn = true;
					if ( msgWrap ) {
						Authentry.showMessage( msgWrap, 'success', i18n.success || 'Success! Redirecting…' );
					}
				} catch ( err ) {
					Authentry._setButtonLoading( btn, false );
					if ( msgWrap ) {
						let message = err.message || ( i18n.error || 'Authentication failed.' );
						// Generic anti-enumeration failure: keep server message; hint to clear username when usernameless is on.
						if ( err.code === 'passkey_login_failed' && usernamelessEnabled ) {
							const hint = i18n.clearUsernameHint || '';
							if ( hint && message.indexOf( hint ) === -1 ) {
								message = message + ' ' + hint;
							}
						}
						Authentry.showMessage( msgWrap, 'error', message );
					}
				} finally {
					// After an error or a cancel, offer username-field suggestions again.
					if ( ! signedIn ) {
						Authentry._resumeConditional();
					}
				}
			} );
		},

		/**
		 * Initialise all sign-in passkey buttons (core login, WooCommerce, shortcode, template action).
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {void}
		 */
		initLoginButton: function () {
			const targets = Authentry.collectLoginButtonTargets();
			targets.forEach( function ( target ) {
				Authentry.bindLoginButton( target.btn, target.msgWrap );
			} );
		},

		/**
		 * State of the username-field passkey suggestions (Conditional UI).
		 *
		 * `target` is set once the page qualifies; `suspended` is true while another passkey
		 * flow owns the browser prompt.
		 *
		 * @since  1.3.0
		 * @author Hossein <hi@hossein.uk>
		 */
		_conditional: {
			controller: null,
			pending: null,
			timer: 0,
			stopped: true,
			suspended: false,
			retried: false,
			target: null,
			onVisible: null,
		},

		/**
		 * Offer the user's passkeys in the username field's autofill list.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {Promise<void>}
		 */
		initConditionalUI: async function () {
			if ( typeof authentryData === 'undefined' || ! authentryData.enableConditionalUi ) {
				return;
			}

			// Only login screens have targets; register and lost-password screens do not.
			const target = Authentry.collectLoginButtonTargets()[ 0 ];
			if ( ! target ) {
				return;
			}

			if ( authentryData.visitorRules && ! Authentry.isPasskeyUiAllowedForVisitor( authentryData.visitorRules ) ) {
				return;
			}

			if ( ! window.PublicKeyCredential || ! window.PublicKeyCredential.isConditionalMediationAvailable ) {
				return;
			}

			try {
				if ( true !== await window.PublicKeyCredential.isConditionalMediationAvailable() ) {
					return;
				}
			} catch ( err ) {
				return;
			}

			const form  = Authentry._ownerForm( target.btn );
			const input = ( form && Authentry.findLoginUsernameInput( form ) ) || Authentry.findLoginUsernameInput();
			if ( ! input ) {
				return;
			}

			const tokens = ( input.getAttribute( 'autocomplete' ) || '' ).split( /\s+/ ).filter( Boolean );
			if ( tokens.indexOf( 'webauthn' ) === -1 ) {
				if ( ! tokens.length ) {
					tokens.push( 'username' );
				}
				tokens.push( 'webauthn' );
				input.setAttribute( 'autocomplete', tokens.join( ' ' ) );
			}

			Authentry._conditional.target = target;
			Authentry._startConditional();
		},

		/**
		 * Start a conditional request unless one is running or another flow is active.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {void}
		 */
		_startConditional: function () {
			const state = Authentry._conditional;
			if ( ! state.target || state.suspended || ! state.stopped ) {
				return;
			}

			state.stopped    = false;
			state.controller = new AbortController();
			state.pending    = Authentry._runConditional( state.controller.signal ).catch( function () {} );
		},

		/**
		 * One conditional request: challenge, browser autofill, verification.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {AbortSignal} signal Aborts this run.
		 * @returns {Promise<void>}
		 */
		_runConditional: async function ( signal ) {
			const state = Authentry._conditional;
			let challengeData;
			let assertion;

			// Errors here are silent and not retried, so a broken setup cannot hammer the server.
			try {
				challengeData = await Authentry.apiFetch( authentryData.apiUrl + '/auth/challenge', 'POST', { mode: 'conditional' } );
				if ( signal.aborted ) {
					return;
				}

				// Replace the challenge shortly before it expires.
				state.timer = window.setTimeout(
					Authentry._refreshConditional,
					Math.max( parseInt( challengeData.timeout, 10 ) - 30000, 20000 )
				);

				assertion = await navigator.credentials.get( {
					mediation: 'conditional',
					signal:    signal,
					publicKey: {
						challenge:        Authentry.base64urlToBuffer( challengeData.challenge ),
						timeout:          challengeData.timeout,
						userVerification: challengeData.userVerification || 'preferred',
						rpId:             challengeData.rp_id,
					},
				} );
			} catch ( err ) {
				return;
			}

			if ( ! assertion || signal.aborted ) {
				return;
			}

			window.clearTimeout( state.timer );

			const target = state.target;
			try {
				await Authentry._verifyAndRedirect( assertion, challengeData.session_token, {
					remember: Authentry._isRememberChecked( target.btn ),
					redirect: target.btn.getAttribute( 'data-redirect' ) || '',
				} );
				Authentry.showMessage( target.msgWrap, 'success', authentryData.i18n.success || 'Success! Redirecting…' );
			} catch ( err ) {
				Authentry.showMessage( target.msgWrap, 'error', err.message || authentryData.i18n.error || 'Authentication failed.' );
				if ( ! signal.aborted && ! state.retried ) {
					state.retried = true;
					state.stopped = true;
					Authentry._startConditional();
				}
			}
		},

		/**
		 * Restart the conditional request with a fresh challenge, waiting for a visible page.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {Promise<void>}
		 */
		_refreshConditional: async function () {
			const state = Authentry._conditional;

			if ( document.hidden ) {
				state.onVisible = function () {
					if ( ! document.hidden ) {
						Authentry._refreshConditional();
					}
				};
				document.addEventListener( 'visibilitychange', state.onVisible );
				return;
			}

			await Authentry._abortConditional();
			// Does nothing if a button or register flow took over in the meantime.
			Authentry._startConditional();
		},

		/**
		 * End the running conditional request and wait until nothing is in flight.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {Promise<void>}
		 */
		_abortConditional: async function () {
			const state = Authentry._conditional;

			window.clearTimeout( state.timer );
			if ( state.onVisible ) {
				document.removeEventListener( 'visibilitychange', state.onVisible );
				state.onVisible = null;
			}

			state.stopped = true;
			if ( state.controller ) {
				state.controller.abort();
			}
			if ( state.pending ) {
				await state.pending;
			}
		},

		/**
		 * Stop suggestions while another passkey flow runs.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {Promise<void>}
		 */
		_stopConditional: async function () {
			Authentry._conditional.suspended = true;
			await Authentry._abortConditional();
		},

		/**
		 * Offer suggestions again after another passkey flow failed or was cancelled.
		 *
		 * @since   1.3.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {void}
		 */
		_resumeConditional: function () {
			Authentry._conditional.suspended = false;
			Authentry._conditional.retried   = false;
			Authentry._startConditional();
		},

		/**
		 * Initialise one or more [authentry_register] shortcode blocks on the front end.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {void}
		 */
		initRegisterShortcodeBlocks: function () {
			const blocks = document.querySelectorAll( '[data-authentry-register-shortcode="1"]' );
			if ( ! blocks.length ) {
				return;
			}

			const i18n = ( typeof authentryData !== 'undefined' ) ? authentryData.i18n : {};

			blocks.forEach( function ( block ) {
				const btn       = block.querySelector( '.authentry-register-shortcode-btn' );
				const msgEl     = block.querySelector( '.authentry-register-shortcode-message' );
				const noticeEl  = block.querySelector( '.authentry-register-shortcode-not-supported' );
				const reloadStr = block.getAttribute( 'data-reload' );
				const doReload  = reloadStr !== '0';

				if ( ! btn ) {
					return;
				}

				Authentry.isSupported().then( function ( supported ) {
					if ( ! supported ) {
						if ( noticeEl ) {
							noticeEl.style.display = 'block';
						}
						btn.style.display = 'none';
					}
				} );

				btn.addEventListener( 'click', async function () {
					Authentry._setButtonLoading( btn, true );
					if ( msgEl ) {
						Authentry.showMessage( msgEl, 'loading', i18n.registering || 'Follow your device prompt…' );
					}

					try {
						await Authentry.register( '' );
						if ( msgEl ) {
							Authentry.showMessage( msgEl, 'success', i18n.registerSuccess || 'Passkey registered successfully!' );
						}
						if ( doReload ) {
							setTimeout( function () {
								window.location.reload();
							}, 1500 );
						} else {
							Authentry._setButtonLoading( btn, false );
						}
					} catch ( err ) {
						Authentry._setButtonLoading( btn, false );
						if ( msgEl ) {
							Authentry.showMessage( msgEl, 'error', err.message || ( i18n.registerError || 'Registration failed.' ) );
						}
					}
				} );
			} );
		},

		/**
		 * Initialise the passkey management UI on the profile page.
		 *
		 * Loads credentials table, attaches rename/delete handlers,
		 * and wires up the add-passkey button (id authentry-register-new).
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @returns {void}
		 */
		initProfilePage: function () {
			const section  = document.getElementById( 'authentry-profile' );
			if ( ! section ) {
				return;
			}

			const i18n    = ( typeof authentryData !== 'undefined' ) ? authentryData.i18n : {};
			const msgEl   = document.getElementById( 'authentry-profile-message' );
			const apiUrl  = ( typeof authentryData !== 'undefined' ) ? authentryData.apiUrl : '/wp-json/authentry/v1';
			const currentUserId = ( typeof authentryData !== 'undefined' ) ? parseInt( authentryData.currentUserId || 0, 10 ) : 0;
			const profileUserId = parseInt( section.getAttribute( 'data-user-id' ) || '0', 10 );
			const manageUserId  = ( profileUserId > 0 && profileUserId !== currentUserId ) ? profileUserId : 0;

			// Check WebAuthn support.
			Authentry.isSupported().then( function ( supported ) {
				const notSupportedEl = document.getElementById( 'authentry-not-supported' );
				const registerBtn    = document.getElementById( 'authentry-register-new' );

				if ( ! supported ) {
					if ( notSupportedEl ) {
						notSupportedEl.classList.remove( 'authentry-is-hidden' );
					}
					if ( registerBtn ) {
						registerBtn.classList.add( 'authentry-is-hidden' );
					}
				}
			} );

			// Admin: remove all passkeys for another user.
			const removeAllBtn = document.getElementById( 'authentry-remove-all-passkeys' );
			if ( removeAllBtn ) {
				removeAllBtn.addEventListener( 'click', function () {
					if ( ! window.confirm( i18n.confirmRemoveAll || 'Remove all passkeys for this user? This cannot be undone.' ) ) {
						return;
					}
					removeAllBtn.disabled = true;
					Authentry.deleteAllCredentials( manageUserId || profileUserId ).then( function () {
						const table = document.getElementById( 'authentry-credentials-table' );
						if ( table && table.parentNode ) {
							table.parentNode.removeChild( table );
						}
						if ( msgEl ) Authentry.showMessage( msgEl, 'success', i18n.removeAllSuccess || 'All passkeys removed.' );
						removeAllBtn.classList.add( 'authentry-is-hidden' );
					} ).catch( function ( err ) {
						removeAllBtn.disabled = false;
						if ( msgEl ) Authentry.showMessage( msgEl, 'error', err.message );
					} );
				} );
			}

			// Attach rename handlers.
			section.querySelectorAll( '.authentry-rename-btn' ).forEach( function ( btn ) {
				btn.addEventListener( 'click', function () {
					const id      = btn.dataset.id;
					const row     = document.getElementById( 'authentry-row-' + id );
					const display = row ? row.querySelector( '.authentry-name-display' ) : null;
					const input   = row ? row.querySelector( '.authentry-name-input' ) : null;

					if ( ! row || ! display || ! input ) return;

					const isEditing = btn.dataset.editing === '1';

					if ( isEditing ) {
						// Save.
						const newName = input.value.trim();
						if ( ! newName ) return;

						btn.textContent = i18n.loading || 'Saving…';
						btn.disabled    = true;

						Authentry.renameCredential( id, newName, manageUserId ).then( function ( result ) {
							display.textContent = result.device_name;
							input.value         = result.device_name;
							display.classList.remove( 'authentry-is-hidden' );
							input.classList.add( 'authentry-is-hidden' );
							btn.textContent       = i18n.rename || 'Rename';
							btn.disabled          = false;
							btn.dataset.editing   = '0';
							if ( msgEl ) Authentry.showMessage( msgEl, 'success', i18n.renameSuccess || 'Renamed successfully.' );
						} ).catch( function ( err ) {
							btn.textContent     = i18n.rename || 'Rename';
							btn.disabled        = false;
							btn.dataset.editing = '0';
							if ( msgEl ) Authentry.showMessage( msgEl, 'error', err.message );
						} );
					} else {
						// Enter edit mode.
						display.classList.add( 'authentry-is-hidden' );
						input.classList.remove( 'authentry-is-hidden' );
						input.focus();
						input.select();
						btn.textContent     = i18n.save || 'Save';
						btn.dataset.editing = '1';
					}
				} );
			} );

			// Attach delete handlers.
			section.querySelectorAll( '.authentry-delete-btn' ).forEach( function ( btn ) {
				btn.addEventListener( 'click', function () {
					const id = btn.dataset.id;

					if ( ! window.confirm( i18n.confirmDelete || 'Are you sure you want to delete this passkey?' ) ) {
						return;
					}

					btn.disabled = true;

					Authentry.deleteCredential( id, manageUserId ).then( function () {
						const row = document.getElementById( 'authentry-row-' + id );
						if ( row ) {
							row.style.transition = 'opacity 0.3s';
							row.style.opacity    = '0';
							setTimeout( function () { if ( row.parentNode ) row.parentNode.removeChild( row ); }, 300 );
						}
						if ( msgEl ) Authentry.showMessage( msgEl, 'success', i18n.deleteSuccess || 'Passkey deleted.' );
					} ).catch( function ( err ) {
						btn.disabled = false;
						if ( msgEl ) Authentry.showMessage( msgEl, 'error', err.message );
					} );
				} );
			} );

			// Register new passkey button.
			const registerBtn = document.getElementById( 'authentry-register-new' );
			if ( registerBtn ) {
				registerBtn.addEventListener( 'click', async function () {
					Authentry._setButtonLoading( registerBtn, true );
					if ( msgEl ) Authentry.showMessage( msgEl, 'loading', i18n.registering || 'Follow your device prompt…' );

					try {
						await Authentry.register( '' );
						if ( msgEl ) Authentry.showMessage( msgEl, 'success', i18n.registerSuccess || 'Passkey registered successfully!' );
						// Reload the page to show updated table.
						setTimeout( function () { window.location.reload(); }, 1500 );
					} catch ( err ) {
						Authentry._setButtonLoading( registerBtn, false );
						if ( msgEl ) Authentry.showMessage( msgEl, 'error', err.message || ( i18n.registerError || 'Registration failed.' ) );
					}
				} );
			}
		},

		/**
		 * Delete a credential via the REST API.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {string|number} credentialId - The DB row ID of the credential.
		 * @returns {Promise<object>} Server response.
		 */
		deleteCredential: async function ( credentialId, userId ) {
			const apiUrl = ( typeof authentryData !== 'undefined' ) ? authentryData.apiUrl : '/wp-json/authentry/v1';
			const nonce  = ( typeof authentryData !== 'undefined' ) ? authentryData.nonce : '';
			let url = apiUrl + '/credential/' + encodeURIComponent( credentialId );
			if ( userId ) {
				url = Authentry._withQueryArg( url, 'user_id', userId );
			}

			const response = await fetch( url, {
				method:      'DELETE',
				headers:     { 'X-WP-Nonce': nonce, 'Content-Type': 'application/json' },
				credentials: 'same-origin',
			} );

			const data = await response.json();
			if ( ! response.ok ) {
				throw new Error( data.message || 'Delete failed.' );
			}
			return data;
		},

		/**
		 * Rename a credential via the REST API.
		 *
		 * @since   1.0.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {string|number} credentialId - The DB row ID of the credential.
		 * @param   {string}        newName       - The new device name.
		 * @param   {number}        [userId]      - Optional other user ID when an admin manages a profile.
		 * @returns {Promise<object>} Server response with updated device_name.
		 */
		renameCredential: async function ( credentialId, newName, userId ) {
			const apiUrl = ( typeof authentryData !== 'undefined' ) ? authentryData.apiUrl : '/wp-json/authentry/v1';
			const body   = { device_name: newName };
			if ( userId ) {
				body.user_id = userId;
			}

			return await Authentry.apiFetch(
				apiUrl + '/credential/' + encodeURIComponent( credentialId ) + '/rename',
				'POST',
				body
			);
		},

		/**
		 * Delete all passkeys for a user (admin managing another profile).
		 *
		 * @since   1.2.0
		 * @author  Hossein <hi@hossein.uk>
		 *
		 * @param   {number} userId Target user ID.
		 * @returns {Promise<object>}
		 */
		deleteAllCredentials: async function ( userId ) {
			const apiUrl = ( typeof authentryData !== 'undefined' ) ? authentryData.apiUrl : '/wp-json/authentry/v1';
			const nonce  = ( typeof authentryData !== 'undefined' ) ? authentryData.nonce : '';
			const url    = Authentry._withQueryArg( apiUrl + '/credentials', 'user_id', userId );

			const response = await fetch( url, {
				method:      'DELETE',
				headers:     { 'X-WP-Nonce': nonce, 'Content-Type': 'application/json' },
				credentials: 'same-origin',
			} );

			const data = await response.json();
			if ( ! response.ok ) {
				throw new Error( data.message || 'Delete failed.' );
			}
			return data;
		},
	};

	// =========================================================================
	// BOOT
	// =========================================================================

	/**
	 * Initialise all Authentry UI components when the DOM is ready.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 */
	function boot() {
		// Keep CSS variables in sync with localised Appearance settings (inline style already sets them; this updates if data changes at runtime).
		if ( typeof authentryData !== 'undefined' && authentryData.primaryColor ) {
			document.documentElement.style.setProperty(
				'--authentry-primary',
				authentryData.primaryColor
			);
		}
		if ( typeof authentryData !== 'undefined' && authentryData.primaryColorHover ) {
			document.documentElement.style.setProperty(
				'--authentry-primary-h',
				authentryData.primaryColorHover
			);
		}

		// Match passkey blocks to General → “Button position” before visitor rules hide/show roots.
		Authentry.applyLoginFormButtonPositions();

		// Honour General tab "visitor display" rules (device + browser) before wiring handlers.
		Authentry.applyVisitorDisplayVisibility();

		Authentry.initLoginButton();
		Authentry.initConditionalUI();
		Authentry.initProfilePage();
		Authentry.initRegisterShortcodeBlocks();
		Authentry.initWpRegisterSignupPasskey();
	}

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', boot );
	} else {
		boot();
	}

	/**
	 * Re-evaluate visitor display when the viewport changes (width can move a device between buckets).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 */
	let visitorResizeTimer = 0;
	window.addEventListener( 'resize', function () {
		if ( visitorResizeTimer ) {
			window.clearTimeout( visitorResizeTimer );
		}
		visitorResizeTimer = window.setTimeout( function () {
			Authentry.applyVisitorDisplayVisibility();
		}, 200 );
	} );

	// Expose globally for theme/plugin developers.
	window.Authentry = Authentry;

} )();