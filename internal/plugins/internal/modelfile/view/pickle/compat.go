package pickle

// fixImports applies the _compat_pickle mapping of CPython, which streams
// of protocols 0 to 2 get by default. A check that leaves it out misses
// __builtin__.eval in a protocol 2 GLOBAL.
func fixImports(mod, name string) (string, string) {
	if r, ok := nameMapping[[2]string{mod, name}]; ok {
		return r[0], r[1]
	}
	if r, ok := importMapping[mod]; ok {
		return r, name
	}
	return mod, name
}

var importMapping = map[string]string{
	"__builtin__": "builtins", "copy_reg": "copyreg", "Queue": "queue", "SocketServer": "socketserver",
	"ConfigParser": "configparser", "repr": "reprlib", "tkFileDialog": "tkinter.filedialog",
	"cPickle": "pickle", "_elementtree": "xml.etree.ElementTree", "FileDialog": "tkinter.filedialog",
	"thread": "_thread", "dummy_thread": "_dummy_thread", "httplib": "http.client", "urllib2": "urllib.request",
	"commands": "subprocess", "UserDict": "collections", "UserList": "collections", "UserString": "collections",
	"exceptions": "builtins", "cStringIO": "io", "StringIO": "io", "urlparse": "urllib.parse",
	"whichdb": "dbm", "anydbm": "dbm", "dbhash": "dbm.bsd", "gdbm": "dbm.gnu", "dumbdbm": "dbm.dumb",
	"HTMLParser": "html.parser", "htmlentitydefs": "html.entities", "Cookie": "http.cookies",
	"cookielib": "http.cookiejar", "BaseHTTPServer": "http.server", "SimpleHTTPServer": "http.server",
	"CGIHTTPServer": "http.server", "xmlrpclib": "xmlrpc.client", "SimpleXMLRPCServer": "xmlrpc.server",
	"robotparser": "urllib.robotparser", "_winreg": "winreg", "markupbase": "_markupbase",
}

var nameMapping = map[[2]string][2]string{
	{"__builtin__", "xrange"}:        {"builtins", "range"},
	{"__builtin__", "reduce"}:        {"functools", "reduce"},
	{"__builtin__", "intern"}:        {"sys", "intern"},
	{"__builtin__", "unichr"}:        {"builtins", "chr"},
	{"__builtin__", "unicode"}:       {"builtins", "str"},
	{"__builtin__", "long"}:          {"builtins", "int"},
	{"__builtin__", "basestring"}:    {"builtins", "str"},
	{"itertools", "izip"}:            {"builtins", "zip"},
	{"itertools", "imap"}:            {"builtins", "map"},
	{"itertools", "ifilter"}:         {"builtins", "filter"},
	{"UserDict", "UserDict"}:         {"collections", "UserDict"},
	{"UserDict", "IterableUserDict"}: {"collections", "UserDict"},
	{"UserList", "UserList"}:         {"collections", "UserList"},
	{"UserString", "UserString"}:     {"collections", "UserString"},
	{"whichdb", "whichdb"}:           {"dbm", "whichdb"},
	{"_socket", "fromfd"}:            {"socket", "fromfd"},
	{"urllib", "urlopen"}:            {"urllib.request", "urlopen"},
	{"urllib", "urlretrieve"}:        {"urllib.request", "urlretrieve"},
	{"urllib", "quote"}:              {"urllib.parse", "quote"},
	{"urllib", "unquote"}:            {"urllib.parse", "unquote"},
	{"urllib", "urlencode"}:          {"urllib.parse", "urlencode"},
	{"exceptions", "StandardError"}:  {"builtins", "Exception"},
}
