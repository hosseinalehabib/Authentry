/**
 * Authentry — Admin JavaScript
 *
 * Handles tab highlighting, colour picker initialisation, and the sticky save footer.
 *
 * @package Authentry
 * @since   1.0.0
 * @author  Hossein <hi@hossein.uk>
 */
( function ( $ ) {
	'use strict';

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
		const enableCheckbox = document.getElementById( 'authentry_enable_wc_passkeys_endpoint' );
		const placementRow   = document.getElementById( 'authentry_wc_my_account_location' );

		if ( ! enableCheckbox || ! placementRow ) {
			return;
		}

		/**
		 * Sync placement field visibility with the enable toggle.
		 *
		 * @returns {void}
		 */
		function syncPlacementVisibility() {
			placementRow.style.display = enableCheckbox.checked ? '' : 'none';
		}

		enableCheckbox.addEventListener( 'change', syncPlacementVisibility );
		syncPlacementVisibility();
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
	}

	$( document ).ready( boot );

} )( jQuery );