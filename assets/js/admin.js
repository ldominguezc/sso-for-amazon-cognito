/* SSO for Amazon Cognito – settings page. */
( function ( $ ) {
	'use strict';

	var l10n = window.ssoacAdmin || {};

	$( function () {
		$( '#ssoac_hide_wp_login' ).on( 'change', function () {
			if ( this.checked && ! window.confirm( l10n.confirmHide ) ) {
				this.checked = false;
			}
		} );

		$( '.ssoac-delete-role' ).on( 'click', function () {
			var $button = $( this );

			if ( ! window.confirm( l10n.confirmDelete ) ) {
				return;
			}

			$button.prop( 'disabled', true ).text( l10n.deleting );

			$.post( window.ajaxurl, {
				action: 'ssoac_delete_role',
				nonce: l10n.nonce,
				role_slug: $button.data( 'role' )
			} ).done( function ( response ) {
				if ( response && response.success ) {
					$button.closest( 'tr' ).fadeOut( function () {
						$( this ).remove();
					} );
				} else {
					window.alert( ( response && response.data ) || l10n.error );
					$button.prop( 'disabled', false ).text( l10n.delete );
				}
			} ).fail( function () {
				window.alert( l10n.error );
				$button.prop( 'disabled', false ).text( l10n.delete );
			} );
		} );
	} );
}( jQuery ) );
