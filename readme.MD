Drop-in PHP login module that's database agnostic, doesn't require any libraries, and supports remember-me functionality.

**Installation using Composer**

Run:

    composer require avokicchi/login-manager

Then use:

    require_once 'vendor/autoload.php';

To load the library.

**Features**
- Simple to add to existing projects
- Remember Me functionality (extend login session lifetime using cookies)
- Secure pages requiring fresh login
- Database agnostic, uses PDO
- No other libraries or dependencies needed
- Simple Key/Value storage on login object that lasts for the duration of the login session in case you need to remember something during login.

**Requirements**
 - php 7.2+ (php 8 is fine)
 - PDO database connection
 - A table with users in it: an id, a username and a password column. They can be called whatever you like.

**Basic usage**

    $login_service = new \Avokicchi\LoginManager\LoginService($pdo, "_myapp");
    $login_service->init("/");

    if ($login_service->login($_POST['username'], $_POST['password'], $remember_me)) {
        // logged in
    } else {
        echo $login_service->getLastError();
    }

    if ($login_service->isLoggedIn()) {
        $user = $login_service->getUser(); // the user's row from your table
    }

    $login_service->logout();

The second argument is the name of the remember-me cookie. Give every login system on the same domain its own name and they won't get in each other's way. `init()` starts the PHP session, so call it before your page outputs anything. It takes the path the cookies apply to, and optionally a domain, like `.example.com` to share a login between subdomains.

Passwords are stored with `password_hash()`. `createUser($username, $password)` does that for you and returns the new user's id, or you can insert users yourself.

For complete pages, see the Examples/ folder.

**Your own table and column names**

It defaults to a table called `users` with the columns `id`, `username` and `password`. If yours are different (email instead of username, pk instead of id, whatever):

    $login_service->setUserTableName("members");
    $login_service->setUserField("username", "email");

If some users should not be able to log in, for instance deleted ones, add a condition:

    $login_service->setExtraCondition("deleted = 0");

The condition goes into the query as you wrote it, so never put anything in it that came from a visitor.

**Remember me, and secure pages**

A normal login lasts as long as the PHP session, half an hour. With Remember Me the visitor also gets a cookie that logs them back in after that, until they have stayed away for longer than the inactivity timeout. That is a week by default, change it before `init()`:

    $login_service->setInactivityTimeout(30 * 24 * 60 * 60);

A login that came back through the cookie is inherently less secure than one where somebody just typed their password. `isLoginSecure()` tells you which one it is, so you can ask for the password again on a page that matters. Logging in again as the same user keeps what you stored with `set()`.

A session is tied to the visitor's IP address and browser. If either changes, the session is dropped: with Remember Me they are quietly logged back in through the cookie (as a login that is not secure), without it they have to log in again.

`programmaticLogin($userId, $rememberMe)` logs somebody in without a password, for when you have checked who they are some other way (a two-factor challenge, for instance).

**Key/Value storage**

    $login_service->set("yourkey", "some value");
    $value = $login_service->get("yourkey");

What you store lasts as long as the login does, remember-me included, and is gone after logging out. It stays on the server, the visitor never sees it.

**Where remember-me logins are kept**

Remember-me logins are files, by default in `cache/sessions/` inside this package (so under `vendor/`). If your `vendor/` folder is inside your document root, or you don't want everyone logged out when the package is reinstalled, point it somewhere else before calling `init()`:

    $login_service->setStoragePath("/var/www/private/login-sessions");

Remember-me logins nobody has used for longer than the inactivity timeout are deleted automatically, on about one request in a hundred. If you would rather do that from a cronjob, switch it off with `$login_service->setAutoPurge(0);` before `init()` and run a script like this one. It needs no database connection, but it must use the same storage path and inactivity timeout as your site:

    require_once 'vendor/autoload.php';
    $login_service = new \Avokicchi\LoginManager\LoginService(null);
    $login_service->setStoragePath("/var/www/private/login-sessions");
    echo $login_service->purgeExpired()." expired logins removed\n";

**When something is off**

If people get logged out and you can't tell why, switch on the log:

    $login_service->setDebugLogging(true);

It writes what happened on every request to `loginmanager.log` in the storage folder (or to a path you give as the second argument). Session ids and cookie values are only logged as short fingerprints, so the log is no use for logging in with. It grows quickly, so switch it off again afterwards.

**Tests**

There are some very basic tests. They need nothing but php with the pdo_sqlite extension:

    php Tests/run.php

**Notes**

I will not extend this library with password recovery, email validation, or two-factor authentication as that goes way beyond the scope of this and would require including libraries and defeats the point of this, which is to provide a simple login system for simple (personal use) projects, or a basic login system to build on top of.

If you want that kind of functionality, I would at the moment probably recommend phpgangsta/googleauthenticator for two factor authentication, and mandrill, mailchimp or mailgun for your email sending needs.

Not included either: protection against somebody trying passwords over and over, and CSRF tokens for your forms. If your project is open to the world, add those yourself.

I hope this is useful to anyone. ~ Avo

In the future, I will create a small demo project that goes into more detail and shows how to use this library with dependency injection.
