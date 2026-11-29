// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/go-authn/directory"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// options is what the flags say.
//
// The flags are the shape of the ONE-IMAGE case and they stay: a person
// sharing a single image should not have to write a configuration file to do
// it. When files ARE given they own the shares and the users, because a share
// defined in two places is a question nobody wants to answer at three in the
// morning.
type options struct {
	files    []string
	image    string
	share    string
	user     string
	pwFile   string
	readOnly bool
	only     []string
	name     string
	isolate  bool
}

func (o *options) bind(f *pflag.FlagSet) {
	f.StringArrayVarP(&o.files, "config", "c", nil,
		"an HCL file, or a directory of .hcl files, describing shares, users and protocols (repeatable)")
	f.StringVarP(&o.image, "image", "i", "", "a disk image to share")
	f.StringVarP(&o.share, "share", "s", "",
		"the name to share it under (default: the image's file name without its extension)")
	f.StringVarP(&o.user, "user", "u", "", "the user a client authenticates as")
	f.StringVarP(&o.pwFile, "password-file", "p", "", "a file holding that user's password")
	f.BoolVar(&o.readOnly, "read-only", false, "refuse every write, whatever the image would allow")
	f.StringArrayVar(&o.only, "protocol", nil,
		"serve only this protocol (repeatable; default: every one this binary has)")
	f.StringVar(&o.name, "name", "FILESHARE", "what the server calls itself to a client")
	f.BoolVar(&o.isolate, "isolate", false,
		"serve each protocol in its own process, each opening only the images it may serve")
}

// longHelp is BUILT, not typed. It said "over SMB, NFS and WebDAV" while the
// binary had five protocols, because a sentence naming them cannot be kept in
// step with a registry by hand -- and under a build tag that leaves one out,
// any fixed sentence is wrong for that build too. protocolNames() is what
// --protocol already answers with, so the help and the error cannot disagree.
func longHelp() string {
	return fmt.Sprintf(`fileshare serves disk images over %s -- the
same images, the same users, the same per-share access, from one
configuration file.

    fileshare --image disk.img --user alice --password-file pw
    fileshare --config /etc/fileshare.d
    fileshare check /etc/fileshare.d

The password comes from a FILE, never a flag: an argument is visible in the
process list to every user on the machine.

The protocols do not agree about the one thing access control needs: whether
the server can tell WHO is asking. SMB proves it with NTLMv2, WebDAV with HTTP
Basic or a bearer token, SFTP with a public key, S3 with a SigV4 signature --
so what a person can be served over depends on what is held for them, and
"fileshare check" prints that matrix before anything is restarted. NFSv3 alone
proves nothing: AUTH_UNIX is a claim the wire cannot check. So a share that
names who may use it is NOT exported over NFS. That is a refusal,
not a warning: a configuration saying "photos belongs to alice" and a protocol
handing photos to whoever connects cannot both be honoured.`, protocolNames())
}

func newRootCmd() *cobra.Command {
	var o options
	root := &cobra.Command{
		Use:           "fileshare",
		Short:         "Share disk images over " + protocolNames(),
		Long:          longHelp(),
		Args:          noArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version(),
		RunE: func(cmd *cobra.Command, args []string) error {
			return serve(cmd, &o, args)
		},
	}
	o.bind(root.PersistentFlags())
	root.SuggestionsMinimumDistance = 2
	root.SetFlagErrorFunc(flagError)
	root.AddCommand(newServeCmd(&o), newCheckCmd(&o), newPasswdCmd(&o), newServeOneCmd(&o), newProvisionerCmd(&o), newWorkerCmd(), newFrontCmd(&o))
	return root
}

func newServeCmd(o *options) *cobra.Command {
	return &cobra.Command{
		Use:           "serve",
		Short:         "Serve the shares and wait for clients",
		Args:          noArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return serve(cmd, o, args)
		},
	}
}

// serve reads the configuration, opens every image, and listens.
func serve(cmd *cobra.Command, o *options, args []string) error {
	cfg, err := configOf(o, nil)
	if err != nil {
		return err
	}
	if cfg.systemShares() {
		// Two processes, and only one of them root: see identity_unix.go.
		if o.isolate {
			return errors.New("--isolate does not go with shares served as their people yet: " +
				"the launcher would have to start one front per protocol")
		}
		return serveWithLauncher(cfg, append(append([]string{}, o.files...), args...), cmd.OutOrStdout())
	}
	ctx, stop := notifyContext(context.Background())
	defer stop()

	if o.isolate {
		// The parent opens NOTHING: the images belong to the children, which
		// is the whole point. What it does check is that the configuration can
		// be honoured this way at all.
		shares := make([]*share, 0, len(cfg.Shares))
		for _, b := range cfg.Shares {
			shares = append(shares, &share{name: b.Name, readOnly: b.ReadOnly,
				allow: b.Allow, writers: b.Writers, protocols: b.Protocols})
		}
		if cfg.Admin != nil || cfg.Metrics != nil {
			// The children open the images and the parent opens nothing, so
			// there is no one process an API change could be applied to, or
			// whose readiness a probe would be asking about.
			return errors.New("--isolate does not go with an admin or a metrics block yet: " +
				"each protocol would be its own process, and neither has one process to answer for")
		}
		if why := isolationRefusal(cfg, shares, cfg.Serves); why != "" {
			return errors.New(why)
		}
		return runIsolated(ctx, cfg, os.Stdout, append(append([]string{}, o.files...), args...))
	}

	srv, err := open(cfg, cmd.OutOrStdout())
	if err != nil {
		return err
	}
	defer srv.Close()

	// A signal closes the listeners, which lets the deferred Close above run
	// so every driver flushes whatever it was holding.
	return srv.run(ctx, cfg)
}

// newCheckCmd is the command a person wants before restarting a server other
// people are using.
func newCheckCmd(o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "check [file or directory...]",
		Short: "Read the configuration, open every image, and say what would be served to whom",
		Long: `check parses the configuration, opens every image read-only to see that it is
really there and that a driver owns it, and prints the whole matrix: every
share against every protocol, and who may read and write it. It changes
nothing and serves nothing.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := configOf(o, args)
			if err != nil {
				return err
			}
			return report(cmd, cfg)
		},
	}
}

func configOf(o *options, args []string) (*config, error) {
	files := append(append([]string{}, o.files...), args...)
	if len(files) > 0 {
		if o.image != "" || o.user != "" || o.pwFile != "" {
			return nil, fmt.Errorf("--config describes the shares and the users; --image, --user and --password-file do not go with it")
		}
		cfg, err := loadConfig(files)
		if err != nil {
			return nil, err
		}
		if err := withState(cfg); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	return o.oneImage()
}

// oneImage is the flag form: one image, one user, every protocol this binary
// has, each on a port that does not need root.
func (o *options) oneImage() (*config, error) {
	if o.image == "" {
		return nil, fmt.Errorf("nothing to serve: --image, or a configuration file")
	}
	if o.user == "" || o.pwFile == "" {
		// A share with no user is every stranger's. Refusing is the only
		// answer that cannot surprise somebody.
		return nil, fmt.Errorf("--image needs --user and --password-file: a share with nobody named on it is open to whoever can reach the port")
	}
	name := o.share
	if name == "" {
		name = defaultShareName(o.image)
	}
	cfg := &config{
		Name:   o.name,
		Users:  []userBlock{{Name: o.user, PasswordFile: o.pwFile}},
		Shares: []shareBlock{{Name: name, Image: o.image, ReadOnly: o.readOnly}},
	}
	for _, p := range protocols {
		if len(o.only) > 0 && !slices.Contains(o.only, p.name) {
			continue
		}
		cfg.Serves = append(cfg.Serves, serveBlock{Protocol: p.name})
	}
	if len(cfg.Serves) == 0 {
		return nil, fmt.Errorf("--protocol names none this binary has: it has %s", protocolNames())
	}
	if err := cfg.check(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// defaultShareName is the image's file name without its extension, which is
// what a person would have typed.
func defaultShareName(path string) string {
	base := path
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	if i := strings.LastIndex(base, "."); i > 0 {
		base = base[:i]
	}
	if base == "" {
		return "disk"
	}
	return base
}

// report prints what would be served, to whom, over what.
//
// The matrix is the point. `allow` and `writers` are easy to get subtly wrong,
// and the failure is silent -- the server starts, and somebody cannot see their
// own share, or everybody can see one that was meant for one person.
func report(cmd *cobra.Command, cfg *config) error {
	out := cmd.OutOrStdout()
	srv, err := open(cfg, out)
	if err != nil {
		return err
	}
	defer srv.Close()

	fmt.Fprintf(out, "%s\n\n", srv.name)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	header := "SHARE\tIMAGE\tFILESYSTEM\tWHO MAY CONNECT\tWHO MAY WRITE"
	for _, b := range cfg.Serves {
		header += "\t" + strings.ToUpper(b.Protocol)
	}
	fmt.Fprintln(w, header)
	// yes: served here. NO: this protocol cannot honour the share's own rules.
	// -: the share names other protocols.
	for _, sh := range srv.shares {
		kind := string(sh.kind)
		if sh.named {
			// The asterisk is explained under the table: this row's driver
			// was chosen by the configuration, so the image was opened as
			// that or refused -- it was not recognised.
			kind += "*"
		}
		image := sh.image
		if sh.block.volume != "" {
			image += "  [volume " + sh.block.volume + "]"
		}
		if sh.partition != "" {
			// The image alone would not say which of its partitions is being
			// served, and that is the thing somebody restarting a server
			// wants to check.
			image += "  [" + sh.partition + "]"
		}
		row := fmt.Sprintf("%s\t%s\t%s\t%s\t%s", sh.name, image, kind, sh.who(), sh.writeAccess())
		for _, b := range cfg.Serves {
			// Asked of the function that DECIDES it, not derived again here:
			// a table that computes the answer a second way is a table that
			// can disagree with the server, and the reader would believe the
			// table.
			p := protocolByName(b.Protocol)
			served, refused := p.exports(cfg, []*share{sh})
			switch {
			case len(served) == 1:
				row += "\tyes"
			case len(refused) == 1:
				row += "\tNO"
			default:
				// Not refused: the share named other protocols.
				row += "\t-"
			}
		}
		fmt.Fprintln(w, row)
	}
	if err := w.Flush(); err != nil {
		return err
	}

	if slices.ContainsFunc(srv.shares, func(sh *share) bool { return sh.named }) {
		fmt.Fprintln(out, "\n* the configuration said which filesystem this is, so the image was opened "+
			"as that or refused; the others were recognised by their own magic")
	}

	// Every refusal, spelled out. A column of NO says what happens; this says
	// why, and a person deciding whether to loosen a share needs the why.
	var said bool
	for _, b := range cfg.Serves {
		p := protocolByName(b.Protocol)
		_, refused := p.exports(cfg, srv.shares)
		for _, sh := range refused {
			if !said {
				fmt.Fprintln(out)
				said = true
			}
			fmt.Fprintf(out, "%s\n", p.refusal(sh))
		}
	}

	if b := cfg.serveBlockFor("smb"); b != nil {
		fmt.Fprintf(out, "\nSMB asks of every client: %s\n", b.smbPolicy())
	}

	fmt.Fprintln(out)
	// What each person can PROVE, and therefore which protocols they can use.
	//
	// This is the honest half of taking users from a directory: an LDAP bind
	// answers WebDAV and cannot answer SMB, because NTLMv2 needs the password
	// or its MD4 and the client never sends one. Said here, with the reason,
	// rather than discovered by somebody at a mount.
	// Where a password was read from, per person: the file, not its contents.
	// A reader checking that alice's password comes from the file they think
	// it does can do it here, without opening anything.
	files := map[string]string{}
	for _, u := range cfg.Users {
		if u.PasswordFile != "" {
			files[u.Name] = u.PasswordFile
		}
	}
	header = "USER\tFROM\tAUTHENTICATES WITH"
	for _, b := range cfg.Serves {
		if protocolByName(b.Protocol).authenticates {
			header += "\t" + strings.ToUpper(b.Protocol)
		}
	}
	fmt.Fprintln(w, header)
	var stranded []string
	for _, who := range srv.sortedIdentities() {
		row, any := canUse(cfg, who)
		fmt.Fprintf(w, "%s\t%s\t%s%s\n", who.Name(), who.Where(), credentials(who, files), row)
		if !any {
			stranded = append(stranded, who.Name())
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}

	// A person who can prove NOTHING here is a person the configuration names
	// and no protocol can serve: worth a line of its own, because the table
	// says it in the negative and a reader scanning columns can miss it.
	if len(stranded) > 0 {
		fmt.Fprintf(out, "\n%s cannot use any protocol here: nothing in %s proves them\n",
			list(stranded), srv.dir.Describe())
	}

	// ⛔ Which protocols a TOKEN can be carried by, which is one. Said in the
	// same place as everything else a person cannot do, because a site that
	// points a browser at this and then tries to mount it over SMB with the
	// same account should find out here.
	if cfg.OIDC != nil {
		fmt.Fprintf(out, "\ntokens from %s are accepted over webdav and nowhere else: "+
			"SMB authenticates with NTLMv2, SFTP with a key, NFS with nothing, and "+
			"S3 with a SigV4 signature -- an HMAC over the request, with no field a "+
			"bearer token fits in\n", cfg.OIDC.Issuer)
		who := "somebody a token names must also be named here"
		if cfg.OIDC.TrustAll {
			who = "trust_all: anybody that provider vouches for is let in, whether or not this file knows them"
		}
		fmt.Fprintf(out, "%s\n", who)
		// ⛔ Whether the provider's names are this file's names (security
		// audit F4). Off, a token or provider certificate is reached only by a
		// share's oidc: rules; on, the provider's "alice" gets the local
		// alice's shares -- which, without domains, is anybody a provider that
		// lets people choose their username lets in.
		switch {
		case !cfg.OIDC.LocalNames:
			fmt.Fprintf(out, "the provider's names are not local names: its %q reaches only shares whose oidc: rules name it, "+
				"not the local %q (local_names = true says they are the same person)\n", "alice", "alice")
		case len(cfg.OIDC.Domains) == 0:
			fmt.Fprintf(out, "local_names, no domains: a token or provider certificate naming %q is given the shares of the local %q -- "+
				"set domains, so a federated name must be scoped, or take the name from a claim the provider controls\n", "alice", "alice")
		}
	}

	// Which protocols a password or a file crosses the network encrypted
	// over, and which in the clear on purpose: the thing to check before
	// pointing a client at this from another machine.
	if cfg.TLS != nil || slices.ContainsFunc(cfg.Serves, func(b serveBlock) bool { return b.Plaintext }) {
		fmt.Fprintln(out)
		for _, b := range cfg.Serves {
			switch {
			case b.quic() && b.ClientCAFile != "":
				fmt.Fprintf(out, "%s: SMB over QUIC on UDP %s, certificate from %s (it must name the host clients dial: a DNS name in its SANs); "+
					"Kerberos AND a client certificate signed by %s, read at start (restart to change the CA)\n",
					b.Protocol, b.Addr, cfg.TLS.describe(), b.ClientCAFile)
			case b.quic():
				fmt.Fprintf(out, "%s: SMB over QUIC on UDP %s, certificate from %s (it must name the host clients dial: a DNS name in its SANs); "+
					"Kerberos only, no client certificate\n", b.Protocol, b.Addr, cfg.TLS.describe())
			case b.TLS && b.ClientCAFile != "":
				fmt.Fprintf(out, "%s: TLS, certificate from %s; clients present one signed by %s (the machine, not the person)\n",
					b.Protocol, cfg.TLS.describe(), b.ClientCAFile)
			case b.TLS:
				fmt.Fprintf(out, "%s: TLS, certificate from %s\n", b.Protocol, cfg.TLS.describe())
			case b.Plaintext:
				fmt.Fprintf(out, "%s: in the clear on %s, on purpose (plaintext = true): TLS must be terminated in front of it\n",
					b.Protocol, b.Addr)
			}
		}
	}

	// Where a revocation comes from, and what happens when it cannot be
	// fetched: the answer a person needs before relying on "I disabled them".
	if o := cfg.OIDC; o != nil && (o.SSHKRLURL != "" || o.SSHKRLFile != "") {
		_, maxAge, _ := o.krlTiming()
		src := o.SSHKRLURL
		if src == "" {
			src = o.SSHKRLFile
		}
		fmt.Fprintf(out, "\nsftp: the provider's SSH certificates are checked against the KRL at %s, at login and on every "+
			"operation; while it is unknown or older than %s they are refused\n", src, maxAge)
	}
	if b := cfg.SSF; b != nil {
		maxAge, retain, _ := b.timing()
		fmt.Fprintf(out, "\nfederated people: revocations come from the shared signals transmitter %s (CAEP session-revoked, "+
			"polled); whatever the provider issued them before a revocation is refused -- tokens, SSH and OpenPubkey "+
			"certificates, NFS certificates -- and open sessions stop. Refused while it is not heard from within %s; "+
			"revocations kept %s in %s\n", b.Transmitter, maxAge, retain, b.StateFile)
	}
	if b := cfg.serveBlockFor("nfs"); b != nil && b.Identity == "certificate" {
		_, maxAge, _ := listTiming("crl", b.CRLRefresh, b.CRLMaxAge)
		src := b.CRLURL
		if src == "" {
			src = b.CRLFile
		}
		fmt.Fprintf(out, "\nnfs: identities come from client certificates signed by %s, revoked by the CRL at %s "+
			"(refused while it is unknown or older than %s).\n"+
			"     ⛔ a Linux client's certificate belongs to a MOUNT: every user of that mount is the person it names\n",
			b.ClientCAFile, src, maxAge)
	}

	if b := cfg.Identity; b != nil {
		var names []string
		for _, sh := range cfg.Shares {
			if sh.Identity == identitySystem {
				names = append(names, sh.Name)
			}
		}
		p := b.policy()
		idle, _ := b.idle()
		fmt.Fprintf(out, "\n%s: served as each person -- a worker per person runs with their uid, gid and groups "+
			"(from the directory's uidNumber and gidNumber, else /etc/passwd), over %s only. "+
			"`fileshare serve` must start as root; it serves the protocols as %s. "+
			"Refused: uid 0, uid below %d, gid below %d%s. Unused workers stop after %s\n",
			list(names), list(identityProtocols), b.ServiceUser, p.MinUID, p.MinGID, denied(p.DenyUIDs), idle)
	}

	// Offline is not absent: whoever reads this before a restart should see
	// that a share they expect is defined and deliberately not served.
	if len(cfg.offline) > 0 {
		names := make([]string, 0, len(cfg.offline))
		for _, b := range cfg.offline {
			names = append(names, b.Name)
		}
		fmt.Fprintf(out, "\n%s: taken offline through the admin API (DisableShare), and not served\n", list(names))
	}

	// Not served either, and not by anybody's choice: a volume share whose
	// volume is gone or failed a check.
	for _, u := range cfg.unavailable {
		fmt.Fprintf(out, "\n%s: made from volume %s, and NOT served: %s\n", u.block.Name, u.block.volume, u.why)
	}
	if a := cfg.Admin; a != nil && a.Provisioner != "" {
		if why := quotaExempt(); why != "" {
			fmt.Fprintf(out, "\nvolumes: this process %s, so it serves no volume share -- ext4 lets it write past a "+
				"project quota. Run `fileshare serve` as an unprivileged user without CAP_SYS_RESOURCE\n", why)
		} else {
			fmt.Fprintf(out, "\nvolumes: created by the provisioner at %s; this process is held by their quotas "+
				"(not root, no CAP_SYS_RESOURCE)\n", a.Provisioner)
		}
	}

	fmt.Fprintln(out, "\nthis configuration can be served")
	return nil
}

// credentials says what a source could give for somebody, in the order a
// reader cares about: never what it IS, only what kind and where from.
func credentials(who *directory.Identity, files map[string]string) string {
	var have []string
	if who.Can(directory.Password) {
		have = append(have, "a password")
	} else if who.Can(directory.Verifier) {
		// A check the directory answers -- a bind, or a hash comparison --
		// which is a different thing from holding the password.
		have = append(have, "a password check")
	}
	if who.Can(directory.NTHash) && !who.Can(directory.Password) {
		have = append(have, "an NT hash")
	}
	if n := len(who.Keys()); n == 1 {
		have = append(have, "1 key")
	} else if n > 1 {
		have = append(have, fmt.Sprintf("%d keys", n))
	}
	if len(have) == 0 {
		return "nothing"
	}
	said := list(have)
	if f := files[who.Name()]; f != "" {
		said += " from " + f
	}
	return said
}

// canUse is one column per authenticating protocol, and whether ANY of them
// said yes -- returned rather than recomputed by comparing the row against a
// string of dashes, which is a spelling test and not a question about people.
func canUse(cfg *config, who *directory.Identity) (row string, any bool) {
	for _, b := range cfg.Serves {
		p := protocolByName(b.Protocol)
		if !p.authenticates {
			continue
		}
		ok := canServeUser(b.Protocol, who, cfg)
		if ok {
			row += "\tyes"
			any = true
			continue
		}
		row += "\t-"
	}
	return row, any
}

// noArgs refuses a leftover argument, and says what one usually means.
func noArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	arg := args[0]
	dashes := "flags take two dashes here -- --config, not -config -- and a single dash is\n" +
		"read as a short flag, which leaves the rest over. `fileshare --help` lists them"
	if strings.ContainsAny(arg, `/\.`) {
		return fmt.Errorf("unexpected argument %q\n\n%s", arg, dashes)
	}
	if near := cmd.Root().SuggestionsFor(arg); len(near) > 0 {
		return fmt.Errorf("unknown command %q\n\nDid you mean this?\n\t%s", arg, strings.Join(near, "\n\t"))
	}
	return fmt.Errorf("unknown command %q\n\nIf you meant a flag: %s", arg, dashes)
}

// flagError says what a single dash means to pflag.
func flagError(cmd *cobra.Command, err error) error {
	msg := err.Error()
	if i := strings.Index(msg, "unknown shorthand flag: "); i >= 0 {
		if j := strings.Index(msg, " in -"); j >= 0 {
			typed := msg[j+len(" in -"):]
			if len(typed) > 1 {
				return fmt.Errorf("%s\n\nflags take two dashes here: --%s, not -%s", msg, typed, typed)
			}
		}
	}
	return err
}

func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "unknown"
}

// denied is deny_uids as the identity summary says it.
func denied(uids []uint32) string {
	if len(uids) == 0 {
		return ""
	}
	s := make([]string, len(uids))
	for i, u := range uids {
		s[i] = strconv.FormatUint(uint64(u), 10)
	}
	return ", uid " + list(s)
}
