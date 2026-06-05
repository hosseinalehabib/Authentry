/**
 * Authentry — Admin JavaScript
 * Handles tab highlighting, colour picker initialisation, and the sticky save footer.
 *
 * @package Authentry
 * @since   1.0.0
 * @author  Hossein <hi@hossein.uk>
 */
( function ( $ ) {

	'use strict';

	/**
	 * Setting keys for passkey reminder sub-options (General tab rows).
	 *
	 * @since  1.1.0
	 * @type {string[]}
	 */
	const PASSKEY_REMINDER_SUB_FIELD_KEYS = [
		'passkey_reminder_message',
		'passkey_reminder_show_admin',
		'passkey_reminder_show_wc_account',
		'passkey_reminder_dismiss_mode',
		'passkey_reminder_show_again',
		'passkey_reminder_dismiss_days',
	];

	/**
	 * Locate a settings table row by its stable field key class.
	 *
	 * @since  1.1.0
	 *
	 * @param {string} fieldKey Setting key slug from PHP field definitions.
	 * @returns {HTMLElement|null}
	 */
	function getSettingsRow( fieldKey ) {
		return document.querySelector( '.authentry-field-row--' + fieldKey );
	}

	/**
	 * Show or hide one settings table row.
	 *
	 * @since  1.1.0
	 *
	 * @param {string}  fieldKey Setting key slug.
	 * @param {boolean} show     Whether the row should be visible.
	 * @returns {void}
	 */
	function toggleSettingsRow( fieldKey, show ) {
		const row = getSettingsRow( fieldKey );

		if ( row ) {
			row.classList.toggle( 'authentry-field-row--hidden', ! show );
		}
	}

	/**
	 * Initialise WordPress colour pickers on settings fields.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @returns {void}
	 */
	function initColorPickers() {
		if ( typeof $.fn.wpColorPicker === 'function' ) {
			$( '.authentry-color-picker' ).wpColorPicker();
		}
	}

	/**
	 * Mark the active in-page tab (submenu and tab bar stay in sync via the same URLs).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @returns {void}
	 */
	function highlightActiveTab() {
		const activeTab = ( typeof authentryAdmin !== 'undefined' && authentryAdmin.activeTab )
			? authentryAdmin.activeTab
			: 'general';

		document.querySelectorAll( '.authentry-tab' ).forEach( function ( tab ) {
			const tabId = tab.getAttribute( 'data-tab' ) || '';

			if ( tabId === activeTab ) {
				tab.classList.add( 'authentry-tab--active' );
				tab.setAttribute( 'aria-selected', 'true' );
			} else {
				tab.classList.remove( 'authentry-tab--active' );
				tab.setAttribute( 'aria-selected', 'false' );
			}
		} );
	}

	/**
	 * Wire the sticky footer save button to the primary form submit input.
	 *
	 * @since  1.0.0
	 * @returns {void}
	 */
	function initStickySaveButton() {
		const stickyBtn = document.getElementById( 'authentry-sticky-save' );
		const submitInput = document.getElementById( 'authentry-save-settings-submit' );

		if ( ! stickyBtn || ! submitInput ) {
			return;
		}

		stickyBtn.addEventListener( 'click', function () {
			submitInput.click();
		} );
	}

	/**
	 * Show or hide the My Account placement row based on the master checkbox.
	 *
	 * @since  1.2.0
	 * @returns {void}
	 */
	function initWcMyAccountLocationToggle() {
		const enableCheckbox = document.getElementById( 'authentry-field-enable_wc_passkeys_endpoint' );

		if ( ! enableCheckbox ) {
			return;
		}

		/**
		 * Sync placement field visibility with the enable toggle.
		 *
		 * @returns {void}
		 */
		function syncPlacementVisibility() {
			toggleSettingsRow( 'wc_my_account_location', enableCheckbox.checked );
		}

		enableCheckbox.addEventListener( 'change', syncPlacementVisibility );
		syncPlacementVisibility();
	}

	/**
	 * Toggle passkey reminder sub-settings based on master enable and dismiss options.
	 *
	 * @since  1.1.0
	 * @returns {void}
	 */
	function initPasskeyReminderSettingsToggle() {
		const masterCheckbox = document.getElementById( 'authentry-field-enable_passkey_reminder' );
		const modeInputs     = document.querySelectorAll( '.authentry-passkey-reminder-dismiss-mode' );
		const showAgainInput = document.querySelector( '.authentry-passkey-reminder-show-again' );

		if ( ! masterCheckbox ) {
			return;
		}

		/**
		 * Resolve whether dismiss is allowed in settings.
		 *
		 * @returns {boolean}
		 */
		function isDismissAllowed() {
			let allowed = false;

			modeInputs.forEach( function ( input ) {
				if ( input.checked && input.value === 'allow_dismiss' ) {
					allowed = true;
				}
			} );

			return allowed;
		}

		/**
		 * Sync all passkey reminder dependent rows.
		 *
		 * @returns {void}
		 */
		function syncReminderSettingsVisibility() {
			const masterOn       = masterCheckbox.checked;
			const dismissAllowed = isDismissAllowed();
			const showAgainOn    = showAgainInput ? showAgainInput.checked : false;

			PASSKEY_REMINDER_SUB_FIELD_KEYS.forEach( function ( fieldKey ) {
				toggleSettingsRow( fieldKey, masterOn );
			} );

			if ( ! masterOn ) {
				return;
			}

			toggleSettingsRow( 'passkey_reminder_show_again', dismissAllowed );
			toggleSettingsRow( 'passkey_reminder_dismiss_days', dismissAllowed && showAgainOn );
		}

		masterCheckbox.addEventListener( 'change', syncReminderSettingsVisibility );

		modeInputs.forEach( function ( input ) {
			input.addEventListener( 'change', syncReminderSettingsVisibility );
		} );

		if ( showAgainInput ) {
			showAgainInput.addEventListener( 'change', syncReminderSettingsVisibility );
		}

		syncReminderSettingsVisibility();
	}

	/**
	 * Boot all admin UI enhancements.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @returns {void}
	 */
	function boot() {
		highlightActiveTab();
		initColorPickers();
		initStickySaveButton();
		initWcMyAccountLocationToggle();
		initPasskeyReminderSettingsToggle();
	}

	$( document ).ready( boot );

} )( jQuery );
