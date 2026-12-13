# bsmartech-cognito-wp-plugin


Cognito Authentication is a WordPress plugin that enables secure login using AWS Cognito, providing OAuth2/OpenID Connect authentication, automatic user creation, and dynamic role mapping based on Cognito groups.

This plugin is ideal for websites that want to replace or enhance the native WordPress login system with AWS Cognito’s secure Hosted UI.

✨ Features

🔐 OAuth 2.0 / OpenID Connect login using AWS Cognito Hosted UI

👤 Automatic WordPress user creation on first login

🔄 Role auto-assignment based on Cognito groups

🎨 Customizable login UI texts and labels

📴 Optional removal of the native WordPress login form

🔍 Support for multiple OAuth scopes (configurable)

🔧 Dedicated admin settings page

🪪 Automatic sync of user email and profile attributes

🚫 Graceful error handling with clear messages

📦 Clean and extensible architecture

📦 Installation

Download or clone this repository.

Upload the plugin folder cognito-authentication to:

/wp-content/plugins/


Activate it in WordPress Admin → Plugins.

Go to Settings → Cognito Auth to configure the plugin.

Enter your AWS Cognito:

Cognito Domain (Hosted UI)

App Client ID

App Client Secret

AWS Region

Add the Callback URL displayed in the plugin settings to your AWS Cognito App Client.

🔧 AWS Cognito Setup

Inside the AWS Console:

Go to Amazon Cognito → User Pools

Select your User Pool

Navigate to App Integration → App Clients and Analytics

Select or create an App Client

Under Hosted UI configuration:

Allowed callback URLs: add the plugin’s callback URL

Allowed sign-out URLs: your site homepage

Grant types:

✔ Authorization Code Grant

OpenID Connect scopes:

✔ openid

✔ email

✔ profile

✔ any additional scopes you plan to use

⚙️ Plugin Settings

All settings are available in Settings → Cognito Auth.

Setting	Description
Enable Cognito Auth	Activates Cognito authentication
Cognito Domain	Your Hosted UI domain
Client ID / Secret	App client credentials
Scopes	Default: openid email
Hide WordPress login screen	Replaces WP login with Cognito-only login
Button Text	Custom text for login button
Alternative Login Text	Text under the button
Login Page Title	Custom title when WP login is hidden
Button Description	Text shown under the button
🔐 Authentication Flow

User clicks Continue With Cognito

User is redirected to Cognito Hosted UI

They authenticate

Cognito sends an authorization code back

Plugin exchanges the code for tokens

User is logged in and assigned the appropriate role

User is redirected into WordPress

❓ FAQ
Does the plugin work with existing WordPress users?

Yes. If the email matches, the user is authenticated and updated.

What if Cognito returns no groups?

The plugin handles it gracefully and preserves the existing WordPress role.

Can I disable the WP login screen?

Yes. Enable Hide WordPress Login to remove the traditional login forms.

I get an “invalid_scope” error. What does it mean?

The scopes you requested aren’t enabled in your App Client.
Enable them under OpenID Connect scopes in Cognito.

📘 Changelog
1.2.0

Enhanced login screen customization

Improved hiding of WordPress native login

Better validation of empty custom text fields

More robust Cognito callback handling

Improved error display

Code refactoring for better reliability

1.1.0

Added customizable titles, button text, and descriptions

Added option to disable WP login form

1.0.0

Initial release
