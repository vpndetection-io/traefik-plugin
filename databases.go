package vpndetection

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// checkEvery is how often the folder is looked at for files that are new, replaced or gone.
	checkEvery = time.Second
	// answerTTL is how long an address's answer is kept, since a visitor's requests come close together.
	answerTTL = time.Minute
)

// databases looks addresses up in the VPNDetection MMDB files of one folder.
type databases struct {
	folder  string
	logger  *logger
	answers *cache

	mu      sync.Mutex
	files   map[string]*databaseFile
	checked time.Time
	// open is files in the order of their names, so that two that answer the same thing always settle it the same way.
	open []*databaseFile
	// had is each database that was ever open, by its ID, and the path it was last at.
	had map[string]string
	// lost is an ID in had that no file holds now, and sparesLost whether any such ID is one that spares people.
	lost       string
	sparesLost bool
}

type databaseFile struct {
	path string
	db   *mmdb
	base string
	info os.FileInfo
}

// presence is each database an address is a signal's by being in.
var presence = map[string]string{
	"vpn_ip": "vpn", "vpn_ip_extended": "vpn", "tor_ip": "tor", "relay_ip": "relay", "hosting_ip": "hosting",
	"dcproxy_ip": "dcproxy", "resproxy_ip": "resproxy", "mobproxy_ip": "mobproxy", "ispproxy_ip": "ispproxy",
}

// read is every database the plugin reads something else from.
var read = map[string]bool{"pubproxy_ip": true, "bot_ip": true}

func openDatabases(folder string, size int, logger *logger) (*databases, error) {
	d := &databases{
		folder: folder, logger: logger, answers: newCache(size, answerTTL),
		files: map[string]*databaseFile{}, had: map[string]string{},
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.refresh()
	if len(d.files) == 0 {
		return nil, errors.New("vpndetection: databases is " + folder + ", which holds no VPNDetection MMDB file")
	}
	return d, nil
}

// lookup is what the files say of an address. A database that was here and can't be read now is an error beside what
// the others say, since its answer is unknown and not a no.
func (d *databases) lookup(ip string) (*record, error) {
	return d.answers.get(ip, func() (*record, error) {
		address := parseIP(ip)
		found := &record{flags: map[string]bool{}}
		files, sparesLost, failure := d.current()
		found.sparesLost = sparesLost
		for _, file := range files {
			fields, err := file.db.lookup(address)
			if err != nil {
				// Being written over where it lies. What it answers is unknown until it is whole again.
				failure = unreadable(file.path, file.base)
				found.sparesLost = found.sparesLost || spares(file.base)
				continue
			}
			file.apply(fields, found)
		}
		return found, failure
	})
}

func unreadable(path, base string) error {
	return &lookupError{kind: "database", message: path + " held " + base + " and can't be read now. Move a new file " +
		"into place rather than writing over the old one, or restart Traefik if you took it away for good"}
}

// apply adds one database's record to what is known, nil being an address the database doesn't hold.
func (f *databaseFile) apply(fields map[string]string, r *record) {
	if signal, ok := presence[f.base]; ok {
		r.flags[signal] = r.flags[signal] || fields != nil
		if signal == "vpn" && fields["provider"] != "" {
			r.vpnProvider = fields["provider"]
		}
		return
	}
	switch f.base {
	case "pubproxy_ip":
		// An address a proxy only listens on isn't where its users' requests come from.
		r.flags["pubproxy"] = r.flags["pubproxy"] || fields["exit"] == "true"
	case "bot_ip":
		r.hasBots = true
		r.verifiedBot = r.verifiedBot || fields["verified_by"] != ""
	}
}

// current is the files as the folder has them now, whether one that spares people is gone, and an error where any is.
func (d *databases) current() ([]*databaseFile, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if time.Since(d.checked) >= checkEvery {
		d.refresh()
	}
	if d.lost != "" {
		return d.open, d.sparesLost, unreadable(d.had[d.lost], d.lost)
	}
	return d.open, false, nil
}

// spares is whether a database is there to let people in, whatever the others say of them.
func spares(base string) bool {
	return base == "relay_ip" || base == "bot_ip"
}

// refresh opens what is new or replaced in the folder. A new file that can't be read leaves the one it replaced in use,
// unless it was written over that one, which is then gone. A replaced file is closed once no lookup holds it, when Go
// collects it.
func (d *databases) refresh() {
	d.checked = time.Now()
	paths, _ := filepath.Glob(filepath.Join(d.folder, "*.mmdb"))
	present := map[string]bool{}
	for _, path := range paths {
		present[path] = true
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		have := d.files[path]
		if have != nil && have.info.Size() == info.Size() && have.info.ModTime().Equal(info.ModTime()) {
			continue
		}
		if have != nil && os.SameFile(have.info, info) {
			delete(d.files, path)
		}
		db, err := openMMDB(path)
		if err != nil {
			d.logger.warn("can't read " + path + ": " + err.Error())
			continue
		}
		base := datasetOf(db.kind)
		if _, ok := presence[base]; !ok && !read[base] {
			d.logger.warn("not using " + path + ", which is " + db.kind)
			_ = db.file.Close()
			continue
		}
		d.files[path] = &databaseFile{path: path, db: db, base: base, info: info}
		d.had[base] = path
	}
	for path := range d.files {
		if !present[path] {
			delete(d.files, path)
		}
	}
	d.settle()
}

// fuller is the database that answers all another does, and more: the other can go once this one is there.
var fuller = map[string]string{"vpn_ip": "vpn_ip_extended"}

// settle puts the files in order and finds a database that was open and isn't.
func (d *databases) settle() {
	open := make([]*databaseFile, 0, len(d.files))
	held := map[string]bool{}
	whole := map[string]bool{}
	for _, file := range d.files {
		open = append(open, file)
		held[file.base] = true
		if !strings.Contains(file.db.kind, ".sample.") {
			whole[file.base] = true
		}
	}
	sort.Slice(open, func(i, j int) bool { return open[i].path < open[j].path })
	d.open = open
	d.lost = ""
	d.sparesLost = false
	for base := range d.had {
		if held[base] || whole[fuller[base]] {
			continue
		}
		if d.lost == "" || base < d.lost {
			d.lost = base
		}
		if spares(base) {
			d.sparesLost = true
		}
	}
}

// A database names itself: "internetdata tor_ip_v1.mmdb", or "internetdata dcproxy_ip_7d_v1.sample.mmdb". VPNDetection's
// files are InternetData's, under its name.
var datasetID = regexp.MustCompile(`^(?:internetdata|vpndetection) ([a-z_]+?)(?:_\d+d)?_v\d+(?:\.sample)?\.mmdb$`)

func datasetOf(kind string) string {
	if match := datasetID.FindStringSubmatch(strings.TrimSpace(kind)); match != nil {
		return match[1]
	}
	return ""
}
