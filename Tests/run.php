<?php
/*
Very basic tests. No libraries needed, only the pdo_sqlite extension:

    php Tests/run.php

Each "request" below is a fresh LoginService on top of whatever session and cookies the last one
left behind, the way a browser would come back. Any PHP warning or notice counts as a failure.
Cookie flags (HttpOnly, SameSite) can't be seen from the command line and are not tested here.
*/

require __DIR__ . '/../src/Avokicchi/LoginManager/LoginService.php';

use Avokicchi\LoginManager\LoginService;

if (!extension_loaded('pdo_sqlite')) {
    fwrite(STDERR, "These tests need the pdo_sqlite extension.\n");
    exit(2);
}

// ---------- A tiny test bench ----------

// Results go straight to the terminal: an echo would count as page output, after which PHP refuses to start sessions.
$failures = 0;
$checks = 0;
$currentTest = '';

function test($name, $fn) {
    global $currentTest;
    $currentTest = $name;
    resetBrowser();
    try {
        $fn();
    } catch (\Throwable $e) {
        fail("threw " . get_class($e) . ": " . $e->getMessage() . " (line " . $e->getLine() . ")");
    }
}

function fail($message) {
    global $failures, $currentTest;
    $failures++;
    fwrite(STDOUT, "FAIL  " . $currentTest . ": " . $message . "\n");
}

function check($condition, $message) {
    global $checks;
    $checks++;
    if (!$condition) {
        fail($message);
    }
}

function same($expected, $actual, $message) {
    check($expected === $actual, $message . " (expected " . var_export($expected, true) . ", got " . var_export($actual, true) . ")");
}

set_error_handler(function ($severity, $message, $file, $line) {
    fail("PHP said: " . $message . " (" . basename($file) . " line " . $line . ")");
    return true;
});

// ---------- A database, a storage folder, a pretend browser ----------

$tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'loginmanager-tests-' . bin2hex(random_bytes(4));
$storage = $tmp . DIRECTORY_SEPARATOR . 'storage' . DIRECTORY_SEPARATOR;
mkdir($tmp . DIRECTORY_SEPARATOR . 'sessions', 0700, true);
ini_set('session.save_path', $tmp . DIRECTORY_SEPARATOR . 'sessions');

$db = new \PDO('sqlite::memory:', null, null, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]);
$db->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, deleted INTEGER DEFAULT 0)');

const COOKIE = '_test';

/** A browser nobody has used yet: no session, no cookies. */
function resetBrowser() {
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
    }
    $_SESSION = [];
    $_COOKIE = [];
    $_SERVER['HTTP_USER_AGENT'] = 'test browser';
    $_SERVER['REMOTE_ADDR'] = '192.0.2.1';
    session_id(bin2hex(random_bytes(16)));
}

/** The browser forgets its session cookie (or the session ran out); the remember-me cookie stays. */
function loseSession() {
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
    }
    $_SESSION = [];
    session_id(bin2hex(random_bytes(16)));
}

/** The next page load: a new LoginService, init() called. */
function request($configure = null) {
    global $db, $storage;
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
    }
    $_SESSION = [];
    $login = new LoginService($db, COOKIE);
    $login->setStoragePath($storage);
    $login->setAutoPurge(0);
    if ($configure) {
        $configure($login);
    }
    $login->init("/");
    return $login;
}

function rememberFiles() {
    global $storage;
    return array_values(array_filter(scandir($storage), function ($f) { return substr($f, -4) === '.txt'; }));
}

function clearStorage() {
    global $storage;
    if (is_dir($storage)) {
        foreach (rememberFiles() as $f) {
            unlink($storage . $f);
        }
    }
}

// ---------- The tests ----------

test('creating users', function () {
    $login = request();
    check($login->createUser('bob', 'bobs password') !== false, "bob should be created");
    check($login->createUser('  alice  ', 'alices password') !== false, "alice should be created");
    same(false, $login->createUser('bob', 'again'), "a second bob should be refused");
    same(false, $login->createUser('   ', 'x'), "an empty username should be refused");
});

test('logging in', function () {
    $login = request();
    same(false, $login->isLoggedIn(), "nobody is logged in to begin with");
    same(null, $login->getUser(), "no user to begin with");
    same(null, $login->getLastError(), "no error to begin with");

    same(false, $login->login('bob', 'wrong', false), "a wrong password is refused");
    $wrongPassword = $login->getLastError();
    same(false, $login->login('nobody', 'wrong', false), "an unknown user is refused");
    same($wrongPassword, $login->getLastError(), "an unknown user gets the same error as a wrong password");
    same(false, $login->isLoggedIn(), "still nobody logged in");

    same(true, $login->verify('bob', 'bobs password'), "verify() accepts the right password");
    same(false, $login->isLoggedIn(), "verify() alone logs nobody in");
    same(true, $login->login(' bob ', 'bobs password', false), "the right password is accepted, spaces round the name ignored");
    same(true, $login->isLoggedIn(), "bob is logged in");
    same(true, $login->isLoginSecure(), "a login with a password is a secure one");
    $user = $login->getUser();
    same('bob', $user['username'], "getUser() returns bob");
    same(true, $login->login('alice', 'alices password', false), "alice, created with spaces round her name, can log in");

    $login = request();
    same(true, $login->isLoggedIn(), "still logged in on the next page");
    $user = $login->getUser();
    same('alice', $user['username'], "and still alice");
    same(0, count(rememberFiles()), "no remember-me file without remember me");
});

test('logging out', function () {
    $login = request();
    $login->login('bob', 'bobs password', true);
    same(1, count(rememberFiles()), "remember me makes one file");
    $login->logout();
    same(false, $login->isLoggedIn(), "logged out");
    same(0, count(rememberFiles()), "the remember-me file is gone");

    same(true, $login->login('bob', 'bobs password', false), "logging in again right after logging out, in the same request");
    $login = request();
    same(true, $login->isLoggedIn(), "that login is still there on the next page");
});

test('the key/value bag', function () {
    $login = request();
    $login->set('colour', 'green');
    same(null, $login->get('colour'), "nothing is stored for somebody who isn't logged in");

    $login->login('bob', 'bobs password', true);
    $login->set('colour', 'green');
    $login->set(5, 'five');
    $login->set(5, 'five again');
    same('green', $login->get('colour'), "a value comes back");
    same('five again', $login->get(5), "a numeric key is overwritten, not renumbered");
    same(null, $login->get('never set'), "an unknown key is null");

    $login = request();
    same('green', $login->get('colour'), "the value is still there on the next page");

    same(true, $login->login('bob', 'bobs password', true), "bob logs in again");
    same('green', $login->get('colour'), "the same user logging in again keeps the bag");
    same(1, count(rememberFiles()), "and the old remember-me file was replaced, not added to");

    $login->login('alice', 'alices password', true);
    same(null, $login->get('colour'), "another user starts with an empty bag");
});

test('remember me', function () {
    clearStorage();
    $login = request();
    $login->login('bob', 'bobs password', true);
    $login->set('colour', 'green');
    $login->set(5, 'five');
    $login->set(5, 'five again');

    loseSession();
    $login = request();
    same(true, $login->isLoggedIn(), "the cookie logs bob back in when the session is gone");
    same(false, $login->isLoginSecure(), "a login from the cookie is not a secure one");
    same('green', $login->get('colour'), "the bag came back with it");
    same('five again', $login->get(5), "a numeric key included, overwritten and not renumbered");
    $user = $login->getUser();
    same('bob', $user['username'], "and it is bob");

    // Without the cookie there is nothing to come back to.
    loseSession();
    $_COOKIE = [];
    $login = request();
    same(false, $login->isLoggedIn(), "no session and no cookie: not logged in");
});

test('a session used from somewhere else', function () {
    clearStorage();
    $login = request();
    $login->login('bob', 'bobs password', false);
    $_SERVER['HTTP_USER_AGENT'] = 'another browser';
    $login = request();
    same(false, $login->isLoggedIn(), "without remember me, another browser on the same session is logged out");

    resetBrowser();
    $login = request();
    $login->login('bob', 'bobs password', true);
    $_SERVER['REMOTE_ADDR'] = '192.0.2.99';
    $login = request();
    same(true, $login->isLoggedIn(), "with remember me, a changed IP address comes back in through the cookie");
    same(false, $login->isLoginSecure(), "as a login that is not secure");
    same(1, count(rememberFiles()), "and the remember-me file was left alone");
});

test('a browser without a user agent', function () {
    clearStorage();
    unset($_SERVER['HTTP_USER_AGENT']);
    $login = request();
    same(true, $login->login('bob', 'bobs password', true), "it can log in");
    $login = request();
    same(true, $login->isLoggedIn(), "and stays logged in");
    loseSession();
    $login = request();
    same(true, $login->isLoggedIn(), "and comes back through the cookie");
});

test('remember-me files a browser asks for', function () {
    clearStorage();
    $_COOKIE[COOKIE] = 'plantedvalue';
    $login = request();
    same(false, $login->isLoggedIn(), "a made up cookie logs nobody in");
    $login->login('bob', 'bobs password', false);
    $login->set('colour', 'green');
    same(0, count(rememberFiles()), "set() never makes a remember-me file out of a cookie value the browser brought");
});

test('old remember-me logins', function () {
    global $storage;
    clearStorage();
    $login = request();
    $login->login('bob', 'bobs password', true);
    $files = rememberFiles();
    $mine = $storage . $files[0];

    // Somebody who never came back, and the log, which is not ours to delete.
    touch($storage . 'abandoned.txt', time() - 30 * 24 * 60 * 60);
    touch($storage . 'loginmanager.log', time() - 30 * 24 * 60 * 60);
    same(1, $login->purgeExpired(), "one expired file is purged");
    same(true, file_exists($mine), "a fresh remember-me file stays");
    same(true, file_exists($storage . 'loginmanager.log'), "the log stays");
    unlink($storage . 'loginmanager.log');

    // The cookie of a login that has gone unused for too long.
    $data = unserialize(file_get_contents($mine));
    $data['last_activity'] = time() - 30 * 24 * 60 * 60;
    file_put_contents($mine, serialize($data));
    loseSession();
    $login = request();
    same(false, $login->isLoggedIn(), "an expired remember-me login does not log in");
    same(false, file_exists($mine), "and its file is deleted");

    // The cleanup script: no database, no init().
    touch($storage . 'abandoned.txt', time() - 30 * 24 * 60 * 60);
    $cron = new LoginService(null);
    $cron->setStoragePath($storage);
    same(1, $cron->purgeExpired(), "purgeExpired() works without a database connection");
});

test('different table and field names, and an extra condition', function () {
    global $db;
    $db->exec('CREATE TABLE members (pk INTEGER PRIMARY KEY, email TEXT UNIQUE, secret TEXT, deleted INTEGER DEFAULT 0)');
    $configure = function ($login) {
        $login->setUserTableName('members');
        $login->setUserField('id', 'pk');
        $login->setUserField('username', 'email');
        $login->setUserField('password', 'secret');
        $login->setExtraCondition('deleted = 0 OR deleted IS NULL');
    };
    $login = request($configure);
    same(false, $login->setUserField('nonsense', 'x'), "an unknown field is refused");
    check($login->createUser('carol@example.com', 'carols password') !== false, "carol is created in the other table");
    same(true, $login->login('carol@example.com', 'carols password', false), "and can log in");
    $user = $login->getUser();
    same('carol@example.com', $user['email'], "getUser() reads the other table");
    $db->exec('UPDATE members SET deleted = NULL');
    same(false, $login->verify('nobody@example.com', 'carols password'), "the OR in the condition doesn't let another name in with carol's password");
    $db->exec('UPDATE members SET deleted = 0');

    $db->exec('UPDATE members SET deleted = 1');
    $login = request($configure);
    check(empty($login->getUser()), "a deleted user is no longer returned");
    same(false, $login->verify('carol@example.com', 'carols password'), "and can no longer log in");
});

// ---------- Done ----------

if (session_status() === PHP_SESSION_ACTIVE) {
    session_write_close();
}
foreach (['storage', 'sessions'] as $dir) {
    foreach (array_diff(scandir($tmp . DIRECTORY_SEPARATOR . $dir), ['.', '..']) as $f) {
        @unlink($tmp . DIRECTORY_SEPARATOR . $dir . DIRECTORY_SEPARATOR . $f);
    }
    @rmdir($tmp . DIRECTORY_SEPARATOR . $dir);
}
@rmdir($tmp);

fwrite(STDOUT, ($failures === 0 ? "OK" : "FAILED") . ": " . $checks . " checks, " . $failures . " failed (PHP " . PHP_VERSION . ")\n");
exit($failures === 0 ? 0 : 1);
