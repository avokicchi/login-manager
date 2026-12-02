<?php

namespace Avokicchi\LoginManager;

/**
 * Class LoginService
 *
 * Extended login module with cookie session restore
 */
class LoginService {

    private $_template;
    private $_cookieName = null;
    private $_cookiePath = null;
    private $_cookieDomain = '';
    private $_urlPath="/";
    private $_secure=false;
    private $_sessionLifetime=1800;
    private $_pdo=null;
	private $_extraCondition=null;

    private $_dbTable = "users";

    private $_dbFields = [
        "id" => "id",
        "username" => "username",
        "password" => "password"
    ];

    private $_inactivityTimeout = 7 * 24 * 60 * 60;//one week
    private $_autoPurge = 100;//init() clears out expired remember-me files on about one request in this many. 0 = never.

    private $_debugLogs = false;
    private $_logPath = null;
    private $_requestId = null;

    /**
    * Instantiates the Login class.
    *
    * @param object $pdo            Database connection, \PDO object. May be null in a script that only calls purgeExpired().
    * @param string $cookieName     name of your cookie.
    *
    * @return void
    */
    function __construct($pdo,$cookieName="_youridx") {
        $this->_pdo=$pdo;
        $this->_cookiePath = __DIR__.DIRECTORY_SEPARATOR."..".DIRECTORY_SEPARATOR."..".DIRECTORY_SEPARATOR."..".DIRECTORY_SEPARATOR."cache".DIRECTORY_SEPARATOR."sessions".DIRECTORY_SEPARATOR;//the package's own folder: under vendor/, so move it with setStoragePath() if vendor/ is inside your documentroot.
        $this->_cookieName = $cookieName;
        $this->_cookiePath=str_replace("\\", "/", $this->_cookiePath);
        // Short per-request id so concurrent requests can be distinguished in the log.
        try {
            $this->_requestId = substr(bin2hex(random_bytes(4)), 0, 8);
        } catch (\Exception $e) {
            $this->_requestId = substr(md5(uniqid('', true)), 0, 8);
        }
    }

    /**
    * Sets the folder the remember-me files (and the debug log) are kept in. Call it before init().
    * It should be outside your publicly shared documentroot. The default is cache/sessions/ inside
    * this package, which is under vendor/ and is emptied whenever the package is reinstalled.
    *
    * @param string $path  Absolute path to a folder the webserver can write to. Created if missing.
    *
    * @return void
    */
    public function setStoragePath($path) {
        $this->_cookiePath = rtrim(str_replace("\\", "/", $path), "/") . "/";
    }

    /**
    * Deletes the remember-me files nobody has used for longer than the inactivity timeout: logins
    * that were never logged out of (a browser that never came back) would otherwise stay on disk
    * for good. init() does this by itself every so often (see setAutoPurge()); call it from a
    * cronjob if you'd rather. It goes by each file's modification time, which every use of a
    * remember-me login renews, and needs the same storage path and inactivity timeout as your
    * site, but no database connection and no init().
    *
    * @return int  How many files were deleted.
    */
    public function purgeExpired() {
        $removed = 0;
        $cutoff = time() - $this->_inactivityTimeout;
        $files = is_dir($this->_cookiePath) ? @scandir($this->_cookiePath) : false;
        if ($files === false) {
            return 0;
        }
        clearstatcache();
        foreach ($files as $file) {
            if (!preg_match('/^[A-Za-z0-9]+\.txt$/', $file)) {
                continue;//only our own files: not the log, not .htaccess
            }
            $mtime = @filemtime($this->_cookiePath . $file);
            if ($mtime !== false && $mtime < $cutoff && @unlink($this->_cookiePath . $file)) {
                $removed++;
            }
        }
        if ($removed > 0) {
            $this->logText("purgeExpired: deleted " . $removed . " expired remember-me file(s)");
        }
        return $removed;
    }

    /**
    * How often init() clears out expired remember-me files by itself. Call it before init().
    *
    * @param int $oneIn  On average once every this many requests (100 by default). 0 switches it
    *                    off, for when a cronjob calls purgeExpired().
    *
    * @return void
    */
    public function setAutoPurge($oneIn) {
        $this->_autoPurge = max(0, (int)$oneIn);
    }

    /**
    * Creates the storage folder if it isn't there yet, with a .htaccess that refuses every
    * web request, in case the folder does end up inside the documentroot (Apache only).
    *
    * @return void
    */
    private function ensureStorage() {
        if (!is_dir($this->_cookiePath)) {
            @mkdir($this->_cookiePath, 0700, true);
        }
        $htaccess = $this->_cookiePath . ".htaccess";
        if (is_dir($this->_cookiePath) && !file_exists($htaccess)) {
            @file_put_contents($htaccess, "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
        }
    }

    /**
    * A short fingerprint of a secret (session id, remember-me hash) for the debug log: enough to
    * tell two apart and follow one through the log, useless for logging in with.
    *
    * @param string $secret  The secret.
    *
    * @return string
    */
    private function mask($secret) {
        return substr(hash('sha256', (string)$secret), 0, 8);
    }

    /**
    * Sends the remember-me cookie: never readable by scripts, HTTPS-only when the site is on HTTPS.
    *
    * @param string $value    The cookie hash, or '' to delete it.
    * @param int    $expires  Expiry timestamp.
    *
    * @return void
    */
    private function sendRememberCookie($value, $expires) {
        if (PHP_VERSION_ID >= 70300) {
            setcookie($this->_cookieName, $value, [
                'expires' => $expires,
                'path' => $this->_urlPath,
                'domain' => $this->_cookieDomain,
                'secure' => $this->_secure,
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
        } else {
            setcookie($this->_cookieName, $value, $expires, $this->_urlPath, $this->_cookieDomain, $this->_secure, true);
        }
    }

    /**
    * Enables/disables verbose logging to a file. Off by default. Session ids and remember-me
    * hashes are logged as short fingerprints, never in full.
    *
    * @param bool        $enabled  Turn logging on or off.
    * @param string|null $logPath  Optional absolute path to the log file. Defaults to
    *                              <storage path>/loginmanager.log (see setStoragePath()).
    *
    * @return void
    */
    public function setDebugLogging($enabled, $logPath = null) {
        $this->_debugLogs = (bool)$enabled;
        if ($logPath !== null) {
            $this->_logPath = $logPath;
        }
    }

    /**
    * Appends one line to the debug log when debug logging is enabled. No-op otherwise.
    *
    * @param string $text  The message.
    *
    * @return void
    */
    private function logText($text) {
        if (!$this->_debugLogs) {
            return;
        }
        $path = $this->_logPath ?: ($this->_cookiePath . "loginmanager.log");
        $script = isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : '-';
        $uri = isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '-';
        $pid = function_exists('getmypid') ? getmypid() : '-';
        $line = "[" . $this->_requestId . " " . date("Y-m-d H:i:s") . " pid=" . $pid . "] "
              . $script . " " . $uri . ": " . $text . "\n";
        //LOCK_EX so concurrent requests don't interleave mid-line.
        @file_put_contents($path, $line, FILE_APPEND | LOCK_EX);
    }

    /**
    * Stores a key/value pair for the duration of your login session.
    *
    * @param string $key    The key
    * @param string $value  The value
    * 
    * @return void
    */
    public function set($key,$value) {
        if($this->isLoggedIn()) {
            if(!isset($_SESSION['bag']) || !is_array($_SESSION['bag'])) {
                $_SESSION['bag'] = [];
            }
            $_SESSION['bag'][$key] = $value;
            // There's only a cookie if Remember Me is on.
            if(isset($_COOKIE) && array_key_exists($this->_cookieName,$_COOKIE)) {
                $cookieHash = $_COOKIE[$this->_cookieName];
                $cookieHash = preg_replace("/[^A-Za-z0-9]/", '', $cookieHash);
                $this->writeCookieData($cookieHash);
            }
        }
    }

    /**
    * Returns the value for a key for something you assigned with set()
    *
    * @param string $key    The key
    *
    * @return mixed
    */
    public function get($key) {
        if(!$this->isLoggedIn()) {
            return null;
        }
        // Try to get from session, if not, then from cookie.
        if(isset($_SESSION['bag']) && is_array($_SESSION['bag']) && array_key_exists($key,$_SESSION['bag'])) {
            return $_SESSION['bag'][$key];
        }
        $cookieHash = is_array($_COOKIE) && array_key_exists($this->_cookieName,$_COOKIE) ? $_COOKIE[$this->_cookieName] : null;
        if(empty($cookieHash)) {
            return null;
        }
        $data = $this->readCookieData($cookieHash);
        // Only this user's own file counts, whatever the browser's cookie says.
        if($data === null || !array_key_exists("user_id",$data) || intval($data["user_id"]) !== intval($_SESSION['user_id'])) {
            return null;
        }
        $bag = isset($data["bag"]) && is_array($data["bag"]) ? $data["bag"] : [];
        return array_key_exists($key,$bag) ? $bag[$key] : null;
    }

    /**
    * Allows overriding default database table name.
    *
    * @param string $tableName  New db table name
    *
    * @return void
    */
    public function setUserTableName($tableName) {
        $tableName = preg_replace("/[^A-Za-z0-9]/", '', $tableName);
        $this->_dbTable=$tableName;
    }

    /**
    * Allows overriding default database field names if yours are different (email instead of username, pk instead of id, whatever)
    *
    * @param string $field  id|username|password
    * @param string $value  New db column name
    * 
    * @return bool
    */
    public function setUserField($field,$value) {
        $value = preg_replace("/[^A-Za-z0-9]/", '', $value);
        if(array_key_exists($field,$this->_dbFields)) {
            $this->_dbFields[$field]=$value;
            return true;
        } else {
            return false;
        }
    }
	
	/**
	* Add extra user condition
	*
	* If you need to add extra stuff to the condition to find a user
	* Use this function.
	*	
	* @param string $condition	Extra WHERE condition (without where or and)
	*
	*/
    public function setExtraCondition($condition) {
		$this->_extraCondition = $condition;
	}

    /**
    * Set inactivity timeout
    *
    * @param integer $timeout  Inactivity time (not accessing the website)in seconds after which the user should be logged out.
    * This value is also used to set the cookie lifetime. If used, it should be set before init.
    * 
    * @return void
    */
    public function setInactivityTimeout($timeout) {
        $this->_inactivityTimeout = $timeout;
    }

    /**
    * Function for extra secure pages. Determines whether your login is the result of a login, 
    * or by an extension of lifetime by a cookie, which is inherently less secure. 
    * You can use this to ask for an extra login action on an extra secure page.
    * 
    * @return bool
    */
    public function isLoginSecure() {
        return $this->isLoggedIn() && isset($_SESSION['secure']) && $_SESSION['secure'];
    }

    /**
    * Initializes login system, starts session, restore login from cookie, etc
    *
    * @param string $path  The ability to set a sub path where cookies apply to, like /account
    * 
    * @return void
    */
    public function init($path="/",$domain='') {
        $this->_urlPath=$path;
        $this->_cookieDomain=$domain;
        $secure = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
        $this->_secure=$secure;
        $this->ensureStorage();
        // Start the session
        ini_set('session.cookie_lifetime', $this->_sessionLifetime);
        session_name('SESSID'.strtoupper($this->_cookieName));
	session_set_cookie_params(
	    $this->_sessionLifetime,
	    $path ?? '/',
	    $domain,
	    $secure,
	    true // httponly
	);
        session_start(['cookie_secure' => $secure,'cookie_httponly' => true,'cookie_path' => $path==null ? '/' : $path]);

        $this->logText("init() path=" . $path . " domain=" . $domain . " secure=" . ($secure ? '1' : '0')
            . " sessionId~" . $this->mask(session_id())
            . " hasRememberCookie=" . (isset($_COOKIE[$this->_cookieName]) ? '1' : '0')
            . " sessionUserId=" . (isset($_SESSION['user_id']) ? $_SESSION['user_id'] : 'unset'));
        //If user is not logged in with a session, but there is a cookie present,
        //Check if user is validly logged in using a cookie

        if (isset($_COOKIE[$this->_cookieName]) && !$this->isLoggedIn()) {
            // Get the hash from the cookie
            $cookieHash = $_COOKIE[$this->_cookieName];
            $cookieHash = preg_replace("/[^A-Za-z0-9]/", '', $cookieHash);
            $cookieFile = $this->_cookiePath . $cookieHash . ".txt";

            $this->logText("cookie restore: attempting hash~" . $this->mask($cookieHash));

            //Lock the cookie file to serialize concurrent requests. Without this, two requests
            //racing through init() could each delete the file and rotate the hash, causing one
            //of them to read "no file" -> getLastActivity returns false -> intval(false)=0 ->
            //treated as expired -> logout destroys the session for both.
            if (!file_exists($cookieFile)) {
                //File is gone (concurrent request already rotated it, or never existed).
                //Skip restoration rather than logging the user out.
                $this->logText("cookie restore: file does not exist for hash~" . $this->mask($cookieHash) . ", skipping (no logout)");
            } else {
                $fp = @fopen($cookieFile, 'r+');
                if ($fp === false || !flock($fp, LOCK_EX)) {//flock is blocking; concurrent requests queue up.
                    $this->logText("cookie restore: failed to open/lock file for hash~" . $this->mask($cookieHash) . ", skipping");
                    if ($fp) fclose($fp);
                } else {
                    $size = fstat($fp)["size"];//not filesize(): that answers from PHP's stat cache, which can be a size from before we held the lock
                    $raw = $size > 0 ? fread($fp, $size) : '';
                    $data = @unserialize($raw);
                    //Track key presence separately from value: user_id=0 is a legitimate id in
                    //some apps, and PHP treats 0 as falsy. A truthy check would log
                    //out user 0 on every cookie restore.
                    $hasUser = is_array($data) && array_key_exists("user_id", $data);
                    $userId = $hasUser ? intval($data["user_id"]) : 0;
                    $lastActivity = is_array($data) && isset($data["last_activity"]) ? intval($data["last_activity"]) : 0;
                    $bag = is_array($data) && isset($data["bag"]) ? $data["bag"] : [];

                    $weekAgo = time() - $this->_inactivityTimeout;
                    $this->logText("cookie restore: hash~" . $this->mask($cookieHash) . " userId=" . $userId
                        . " lastActivity=" . $lastActivity . " weekAgo=" . $weekAgo
                        . " inactiveFor=" . (time() - $lastActivity) . "s"
                        . " bagSize=" . (is_array($bag) ? count($bag) : 0));

                    if ($lastActivity < $weekAgo) {
                        $this->logText("cookie restore: EXPIRED (lastActivity " . $lastActivity . " < " . $weekAgo . "), calling logout()");
                        flock($fp, LOCK_UN);
                        fclose($fp);
                        $this->logout();
                    } elseif ($hasUser) {
                        //Update last_activity in place, keep same hash. No rotation, no delete.
                        $newData = [
                            "user_id" => $userId,
                            "last_activity" => time(),
                            "bag" => $bag,
                        ];
                        ftruncate($fp, 0);
                        rewind($fp);
                        fwrite($fp, serialize($newData));
                        fflush($fp);
                        flock($fp, LOCK_UN);
                        fclose($fp);

                        //Restore session state directly instead of calling programmaticLogin,
                        //which would generate a new cookie hash and a new file.
                        $_SESSION['user_id'] = $userId;
                        $_SESSION['user_agent'] = $this->server('HTTP_USER_AGENT');
                        $_SESSION['ip'] = $this->server('REMOTE_ADDR');
                        $_SESSION['bag'] = $bag;
                        $_SESSION['secure'] = false;

                        //Refresh the cookie expiration in the browser
                        $this->sendRememberCookie($cookieHash, time() + $this->_inactivityTimeout);
                        $this->logText("cookie restore: RESTORED userId=" . $userId . " hash~" . $this->mask($cookieHash) . " (no rotation)");
                    } else {
                        $this->logText("cookie restore: file had no valid userId for hash~" . $this->mask($cookieHash) . ", skipping");
                        flock($fp, LOCK_UN);
                        fclose($fp);
                    }
                }
            }
        }
        if ($this->_autoPurge > 0 && mt_rand(1, $this->_autoPurge) === 1) {
            $this->purgeExpired();
        }
        if(!$this->isLoggedIn()) {
            @session_regenerate_id();// regenerate session cookie with correct expiration. seems to work to resolve PHP assigning random session expiration times sometimes...
        }
    }

    /**
    * Sets the current error produced by verify()
    *
    * @param string       The error
    * 
    * @return void
    */
    private function setLastError($err) {
        $_SESSION['last_login_error']=$err;
    }

    /**
    * Gets the last error produced by verify()
    *
    * @return string|null  The error, or null if there hasn't been one
    */
    public function getLastError() {
        return isset($_SESSION['last_login_error']) ? $_SESSION['last_login_error'] : null;
    }

    /**
    * A value from $_SERVER, or null if the request didn't come with one: a client that sends no
    * user agent (curl, a monitoring check) is still a client.
    *
    * @param string $key  HTTP_USER_AGENT, REMOTE_ADDR, ...
    *
    * @return string|null
    */
    private function server($key) {
        return isset($_SERVER[$key]) ? $_SERVER[$key] : null;
    }

    /**
    * Generates a hash to store the cookie with
    *
    * @param int $userId   The user ID
    * 
    * @return string       The hash
    */
    private function generateCookieHash($userId) {
        $keyspace = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
        $token = '';
        $max = mb_strlen($keyspace, '8bit') - 1;
        for ($i = 0; $i < 16; ++$i) {
            $token .= $keyspace[random_int(0, $max)];
        }
        return hash('sha256', $userId . $token);
    }

    /**
    * Reads a remember-me file, waiting for anybody who is in the middle of writing it: read
    * without the lock, a file caught half-written is empty and looks like no login at all.
    *
    * @param string $cookieHash   The hash for the cookie filename
    *
    * @return array|null          What the file holds (user_id, last_activity, bag), or null if there is no such file or it can't be read
    */
    private function readCookieData($cookieHash) {
        $cookieHash = preg_replace("/[^A-Za-z0-9]/", '', $cookieHash);
        if ($cookieHash === '') {
            return null;
        }
        $fp = @fopen($this->_cookiePath . $cookieHash . ".txt", 'r');
        if ($fp === false) {
            return null;
        }
        if (!flock($fp, LOCK_SH)) {
            fclose($fp);
            return null;
        }
        $data = @unserialize((string)stream_get_contents($fp));
        flock($fp, LOCK_UN);
        fclose($fp);
        return is_array($data) ? $data : null;
    }

    /**
    * Deletes a remember-me file.
    *
    * @param string $cookieHash     The hash for the cookie filename
    * @param string $reason         Why, for whoever reads the calling code.
    *
    * @return bool                  Whether something was removed or not.
    */
    private function clearCookie($cookieHash,$reason=null) {
        $cookieHash = preg_replace("/[^A-Za-z0-9]/", '', $cookieHash);
        $cookieFile = $this->_cookiePath. $cookieHash . ".txt"; 
        if (file_exists($cookieFile)) {
            @unlink($cookieFile);
            return true;
        } else {
            return false;
        }
    }

    /**
     * Saves the user's id and current time and key/value storage bag in a file on the server with the hash as the file name.
     *
     * @param string $cookieHash    The cookie hash
     * @param bool   $create        True only for a hash we have just generated ourselves. Otherwise the hash
     *                              came from the browser, and is only written to if its file already exists
     *                              and belongs to the logged in user: a browser must never be able to choose
     *                              a value and have it become a valid login.
     * 
     * @return void
     */
    private function writeCookieData($cookieHash, $create = false) {
        $userId=$_SESSION['user_id'];
        $data = [
            "user_id" => $userId,
            "last_activity" => time(),
            "bag" => isset($_SESSION['bag']) ? $_SESSION['bag'] : []
        ];
        $cookieHash = preg_replace("/[^A-Za-z0-9]/", '', $cookieHash);
        $cookieFile = $this->_cookiePath. $cookieHash . ".txt";

        //Lock for the read-modify-write so concurrent set()/programmaticLogin() calls don't
        //clobber each other or leave the file half-written (which would unserialize to false and look like a missing/expired session
        $fp = @fopen($cookieFile, $create ? 'c+' : 'r+');
        if ($fp === false) {
            return;
        }
        if (!flock($fp, LOCK_EX)) {
            fclose($fp);
            return;
        }
        //Merge with any existing bag on disk so a concurrent set() in another request
        //isn't overwritten by our stale in-memory copy.
        $size = fstat($fp)["size"];//not filesize(): that answers from PHP's stat cache, which can be a size from before we held the lock
        $existing = null;
        if ($size > 0) {
            rewind($fp);
            $existing = @unserialize(fread($fp, $size));
        }
        if (!$create && (!is_array($existing) || !array_key_exists("user_id", $existing) || intval($existing["user_id"]) !== intval($userId))) {
            $this->logText("writeCookieData: hash~" . $this->mask($cookieHash) . " is not this user's remember-me file, not writing");
            flock($fp, LOCK_UN);
            fclose($fp);
            return;
        }
        if ($size > 0) {
            if (is_array($existing) && isset($existing["bag"]) && is_array($existing["bag"])) {
                $data["bag"] = array_replace($existing["bag"], $data["bag"]);//not array_merge: that renumbers numeric keys
            }
        }
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, serialize($data));
        fflush($fp);
        flock($fp, LOCK_UN);
        fclose($fp);
    }

    /**
    * Verifies a user's login details and returns success
    * 
    * @param string $username  The username
    * @param string $password  The password
    * 
    * @return bool
    */
    public function verify($username, $password) {
        // Query database for user with matching username
        $username=trim((string)$username);
		
		$query = "SELECT * FROM ".$this->_dbTable." WHERE ".$this->_dbFields["username"]." = :username";
		if(!empty($this->_extraCondition)){
			$query = $query . " AND ".$this->_extraCondition;
		}
		
        $stmt = $this->_pdo->prepare($query);
        $stmt->execute([":username" => $username]);
        $user = $stmt->fetch(\PDO::FETCH_ASSOC);
        // Check if user was found
        if (!empty($user)) {
            // Verify password
            if (password_verify((string)$password, (string)$user[$this->_dbFields["password"]])) {
                // Password is correct
                return true;
            } else {
                // Password is incorrect
                $this->setLastError("Login details incorrect.");
                return false;
            }
        } else {
            // User not found. Same message as a wrong password, and the same work done (a password
            // hash takes a noticeable time), so neither the answer nor how long it took tells
            // anybody which usernames exist.
            password_hash((string)$password, PASSWORD_DEFAULT);
            $this->setLastError("Login details incorrect.");
            return false;
        }
    }

    /**
    * Gets a user's ID from their username.
    * 
    * @param string $username  The username
    * 
    * @return integer
    */
    private function getUserIdByUsername($username) {
        $username=trim((string)$username);
        // Query the database for the user ID
		
		$query = "SELECT * FROM ".$this->_dbTable." WHERE ".$this->_dbFields["username"]." = :username";
		if(!empty($this->_extraCondition)){
			$query = $query . " AND ".$this->_extraCondition;
		}
		
        $stmt = $this->_pdo->prepare($query);
        $stmt->execute([":username" => $username]);
        $user = $stmt->fetch(\PDO::FETCH_ASSOC);
        // If the user was found, return the user ID
        if ($user) {
            return $user[$this->_dbFields["id"]];
        }
        // If the user was not found, return null
        return null;
    }

    /**
    * Verifies a passed username and password, and logs a user in, either with or without cookie login extension.
    * 
    * @param string $username   The username
    * @param string $password   The password
    * @param bool $rememberMe   Extend login lifetime using cookies.
    * 
    * @return bool
    */
    public function login($username, $password, $rememberMe) {
        $username=trim((string)$username);
        // Verify the username and password
        if (!$this->verify($username, $password)) {
            return false;
        }
        // Get the user ID
        $user_id = $this->getUserIdByUsername($username);
        $this->programmaticLogin($user_id,$rememberMe);
        $_SESSION['secure'] = true;
        return true;
    }

    /**
    * Performs the actions that log the user in. Can also be used to programatically force a login, for instance if you implement security challenges with 2fa.
    * 
    * @param integer    $userId         The user's ID.
    * @param bool       $rememberMe     Extend login lifetime using cookies.
    * 
    * @return void
    */
    public function programmaticLogin($userId, $rememberMe) {
        $userId=(int)$userId;
        // The bag stays when the same user logs in again (asked for their password on a secure
        // page, say). Anybody else starts with an empty one.
        $sameUser = isset($_SESSION['user_id']) && intval($_SESSION['user_id']) === $userId;
        if (!$sameUser || !isset($_SESSION['bag']) || !is_array($_SESSION['bag'])) {
            $_SESSION['bag'] = [];
        }
        // Set session variables
        $_SESSION['user_id'] = $userId;
        $_SESSION['user_agent'] = $this->server('HTTP_USER_AGENT');
        $_SESSION['ip'] = $this->server('REMOTE_ADDR');
        // A new login replaces the remember-me login this browser came with, if any: its file goes,
        // so the old hash stops working.
        $oldHash = is_array($_COOKIE) && array_key_exists($this->_cookieName,$_COOKIE) ? $_COOKIE[$this->_cookieName] : null;
        if (!empty($oldHash)) {
            $this->clearCookie($oldHash,"new login");
            unset($_COOKIE[$this->_cookieName]);
            if (!$rememberMe) {
                $this->sendRememberCookie('', time() - 3600);
            }
        }
        // Set cookie
        if ($rememberMe) {
            $cookieHash = $this->generateCookieHash($userId);
            $this->writeCookieData($cookieHash, true);
            $this->sendRememberCookie($cookieHash, time() + $this->_inactivityTimeout);
            $_COOKIE[$this->_cookieName] = $cookieHash;//so a set() later in this request writes to the new file
            $this->logText("programmaticLogin: userId=" . $userId . " rememberMe=1 newHash~" . $this->mask($cookieHash)
                . " urlPath=" . $this->_urlPath . " domain=" . $this->_cookieDomain);
        } else {
            $this->logText("programmaticLogin: userId=" . $userId . " rememberMe=0 (no cookie set)");
        }
    }

    /**
    * Logs the user out.
    * 
    * @return void
    */
    public function logout() {
        if ($this->_debugLogs) {
            // Caller info so we know what triggered the logout (hijack check, expiry, explicit, etc.).
            $bt = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 3);
            $caller = '<unknown>';
            if (isset($bt[1])) {
                $fn = isset($bt[1]['function']) ? $bt[1]['function'] : '?';
                $cl = isset($bt[1]['class']) ? $bt[1]['class'] : '';
                $ln = isset($bt[1]['line']) ? $bt[1]['line'] : (isset($bt[0]['line']) ? $bt[0]['line'] : '?');
                $caller = ($cl ? $cl . '::' : '') . $fn . ' line ' . $ln;
            }
            $this->logText("logout() called from " . $caller
                . " sessionUserId=" . (isset($_SESSION['user_id']) ? $_SESSION['user_id'] : 'unset')
                . " hasRememberCookie=" . (isset($_COOKIE[$this->_cookieName]) ? '1' : '0'));
        }
        $this->dropSession();
        $cookieHash = is_array($_COOKIE) && array_key_exists($this->_cookieName,$_COOKIE) ? $_COOKIE[$this->_cookieName] :  null;
        if(!empty($cookieHash)) {
            $this->clearCookie($cookieHash,"logout");
        }
        // Delete remember me cookie
        $this->sendRememberCookie('', time() - 3600);
    }

    /**
    * Throws away the PHP session's data and id and leaves a fresh, empty session running, so
    * whatever the rest of the request stores (a login right after a logout, say) is still saved.
    * The remember-me cookie is not touched.
    *
    * @return void
    */
    private function dropSession() {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            // A new id, the old session's file deleted. If the page has already started output no
            // new cookie can be sent, so all that's left is to destroy it.
            if (headers_sent() || !@session_regenerate_id(true)) {
                session_destroy();
            }
        }
    }

    /**
    * Returns the user object associated with the login session.
    * 
    * @return mixed
    */
    public function getUser() {
        // Check if user is logged in
        if ($this->isLoggedIn()) {
            // Get user id from session
            $userId = $_SESSION['user_id'];
            // Query database for user details	
			
			$query = "SELECT * FROM ".$this->_dbTable." WHERE ".$this->_dbFields["id"]." = :user_id";
			if(!empty($this->_extraCondition)){
				$query = $query . " AND ".$this->_extraCondition;
			}
						
            $stmt = $this->_pdo->prepare($query);
            $stmt->execute([":user_id" => $userId]);
            $user = $stmt->fetch(\PDO::FETCH_ASSOC);
            // Return user details as associative array
            return $user;
        } else {
            // User is not logged in so return null
            return null;
        }
    }

    /**
    * Creates a user
    * 
    * @param string $username   The username
    * @param string $password   The password
    * 
    * @return integer|bool          Successful or not, if successful, a user id.
    */
    public function createUser($username,$password) {
        $username = trim((string)$username);//verify() trims what's typed in, so a name stored with spaces round it could never log in
        if ($username === '') {
            return false;
        }
        try {
            $stmt = $this->_pdo->prepare("INSERT INTO ".$this->_dbTable." (".$this->_dbFields["username"].",".$this->_dbFields["password"].") VALUES (:username,:password)");
            // A PDO connection that isn't in exception mode says false rather than throwing.
            if (!$stmt || !$stmt->execute([":username" => $username, ":password" => password_hash((string)$password, PASSWORD_DEFAULT)])) {
                return false;
            }
            return $this->_pdo->lastInsertId();
        } catch(\Throwable $e){
            return false;
        }
    }

    /**
    * Checks whether the user is logged in, and performs some security checks.
    * 
    * @return bool
    */
    public function isLoggedIn() {
        // Check if user ID is set in session
        if (isset($_SESSION['user_id'])) {
            // Verify user agent/ip
            if (isset($_SESSION['ip']) && array_key_exists('user_agent',$_SESSION) && $_SESSION['user_agent'] === $this->server('HTTP_USER_AGENT') && $_SESSION['ip']===$this->server('REMOTE_ADDR')) {
                // User is logged in
                return true;
            } else {
                // User agent mismatch, possible session hijacking attempt
                $sessIp = isset($_SESSION['ip']) ? $_SESSION['ip'] : '<unset>';
                $sessUa = isset($_SESSION['user_agent']) ? $_SESSION['user_agent'] : '<unset>';
                $reqIp  = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '<unset>';
                $reqUa  = isset($_SERVER['HTTP_USER_AGENT']) ? $_SERVER['HTTP_USER_AGENT'] : '<unset>';
                $this->logText("isLoggedIn: HIJACK CHECK FAILED, dropping the session."
                    . " session.ip=" . $sessIp . " request.ip=" . $reqIp
                    . " session.ua=" . $sessUa . " request.ua=" . $reqUa);
                // Only the session goes: a stolen session id must not be able to delete the real
                // user's remember-me login, and somebody whose IP changed (a phone changing
                // network) gets back in through their cookie, as a non-secure login.
                $this->dropSession();
            }
        }
        // User is not logged in
        return false;
    }

}
