/* SSO for Amazon Cognito – logout interstitial. */
( function () {
	'use strict';

	var config = window.ssoacLogout;
	if ( ! config || ! config.logoutUrl ) {
		return;
	}

	var attempts = 0;
	var maxAttempts = 3;

	function goHome() {
		window.setTimeout( function () {
			window.location.href = config.returnUrl;
		}, 1000 );
	}

	// Cognito redirects back to returnUrl when it is an allowed sign-out URL.
	function tryRedirect() {
		attempts++;
		window.setTimeout( function () {
			window.location.href = config.logoutUrl;
		}, 1000 );

		// Still here after 3 s: Cognito did not redirect back.
		window.setTimeout( function () {
			if ( attempts < maxAttempts ) {
				tryIframe();
			} else {
				goHome();
			}
		}, 3000 );
	}

	// Load the logout URL in a hidden iframe so the Cognito session cookie is cleared.
	function tryIframe() {
		attempts++;
		var iframe = document.createElement( 'iframe' );
		iframe.style.display = 'none';
		iframe.src = config.logoutUrl;
		iframe.onload = goHome;
		document.body.appendChild( iframe );
		window.setTimeout( goHome, 4000 );
	}

	tryRedirect();
}() );
