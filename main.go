// upin is the command line face of github.com/pablo-botella/upin:
// it mints a private CA and the server certificate it signs, inspects a
// certificate already in place, manages the CA in the operating system
// trust store and browses the Windows certificate store.
//
// It is a thin wrapper: every subcommand calls the package function of the
// same purpose.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/pablo-botella/upin"
)

// errUsage marks a command line mistake: the message has been printed
// already and the process exits with status 2.
var errUsage = errors.New("usage")

// errNegative marks a check that ran fine and answered "no": warnings on
// inspect, an untrusted CA on trust-status. The process exits with status 1.
var errNegative = errors.New("negative")

type command struct {
	name    string
	summary string
	run     func(args []string) error
}

var commands = []command{
	{"generate", "create or reuse a CA and issue the server certificate", runGenerate},
	{"inspect", "report what is wrong with an existing server certificate", runInspect},
	{"trust-install", "install a CA certificate in the system trust store", runTrustInstall},
	{"trust-remove", "remove a CA certificate from the system trust store", runTrustRemove},
	{"trust-status", "tell whether the system trusts a CA certificate", runTrustStatus},
	{"store-browse", "pick a certificate from the Windows certificate store", runStoreBrowse},
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	name := os.Args[1]
	if name == "help" || name == "-h" || name == "-help" || name == "--help" {
		usage()
		return
	}
	for _, c := range commands {
		if c.name != name {
			continue
		}
		err := c.run(os.Args[2:])
		switch {
		case err == nil:
			return
		case errors.Is(err, flag.ErrHelp):
			return
		case errors.Is(err, errUsage):
			os.Exit(2)
		case errors.Is(err, errNegative):
			os.Exit(1)
		default:
			fmt.Fprintf(os.Stderr, "upin %s: %v\n", name, err)
			os.Exit(1)
		}
	}
	fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", name)
	usage()
	os.Exit(2)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: upin <command> [options]")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Commands:")
	for _, c := range commands {
		fmt.Fprintf(os.Stderr, "  %-14s %s\n", c.name, c.summary)
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "Run 'upin <command> -h' for the options of a command.")
}

// newFlagSet returns the flag set of a subcommand, with a usage text made
// of the synopsis line and the option defaults.
func newFlagSet(name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: upin %s %s\n", name, synopsis)
		hasFlags := false
		fs.VisitAll(func(*flag.Flag) { hasFlags = true })
		if hasFlags {
			fmt.Fprintln(os.Stderr)
			fs.PrintDefaults()
		}
	}
	return fs
}

// parse parses args and maps a parsing failure to errUsage; flag has
// printed the message and the usage text by then.
func parse(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return err
	}
	return errUsage
}

// usageError prints msg and the usage of fs, and returns errUsage.
func usageError(fs *flag.FlagSet, msg string) error {
	fmt.Fprintln(os.Stderr, msg)
	fmt.Fprintln(os.Stderr)
	fs.Usage()
	return errUsage
}

// onePath parses args for a subcommand whose only argument is a file path.
func onePath(name, synopsis string, args []string) (string, error) {
	fs := newFlagSet(name, synopsis)
	if err := parse(fs, args); err != nil {
		return "", err
	}
	if fs.NArg() != 1 {
		return "", usageError(fs, "exactly one certificate file is expected")
	}
	return fs.Arg(0), nil
}

// ---

func runGenerate(args []string) error {
	var o upin.CertGenOptions
	var caThumbprint string
	fs := newFlagSet("generate", "-host name [options]")
	fs.StringVar(&o.Hostname, "host", "", "server `name` or IP address the certificate is issued for (required)")
	fs.StringVar(&o.CertsDir, "dir", "certs", "output `folder` for the certificate files")
	fs.StringVar(&o.ServerCertName, "name", "server", "base `name` of the server certificate files")
	fs.StringVar(&o.Organization, "org", "Local", "X.509 organization `name`")
	fs.StringVar(&o.CAName, "ca-name", "", "common `name` of a newly created CA (default: the organization plus \" CA\")")
	fs.IntVar(&o.CAYears, "ca-years", 10, "validity in `years` of a newly created CA")
	fs.IntVar(&o.ServerYears, "server-years", 2, "validity in `years` of the server certificate")
	fs.StringVar(&o.CACertPath, "ca-cert", "", "sign with the CA in this PEM `file` (needs -ca-key)")
	fs.StringVar(&o.CAKeyPath, "ca-key", "", "private key PEM `file` of the -ca-cert CA")
	fs.StringVar(&caThumbprint, "ca-thumbprint", "", "sign with the CA of this `thumbprint` in the Windows certificate store")
	fs.BoolVar(&o.ForceServer, "force", false, "issue a new server certificate even when the current one is still good")
	fs.BoolVar(&o.Overwrite, "overwrite", false, "with -force, replace the existing server certificate files")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageError(fs, "unexpected argument: "+fs.Arg(0))
	}
	if o.Hostname == "" {
		return usageError(fs, "-host is required")
	}
	if (o.CACertPath == "") != (o.CAKeyPath == "") {
		return usageError(fs, "-ca-cert and -ca-key go together")
	}
	if caThumbprint != "" && o.CACertPath != "" {
		return usageError(fs, "-ca-thumbprint cannot be combined with -ca-cert and -ca-key")
	}
	if o.CAName == "" {
		o.CAName = o.Organization + " CA"
	}

	if caThumbprint != "" {
		cert, key, err := upin.LoadCAFromStore(caThumbprint)
		if err != nil {
			return err
		}
		o.CACert = cert
		o.CAKey = key
	}

	paths, err := upin.GenerateCerts(o)
	if err != nil {
		return err
	}

	caState := "reused"
	if paths.CACreated {
		caState = "created"
	}
	serverState := "reused"
	if paths.ServerCreated {
		serverState = "created"
	}
	fmt.Printf("CA certificate (%s): %s\n", caState, paths.CACert)
	if paths.CAKey != "" {
		fmt.Printf("CA key: %s\n", paths.CAKey)
	}
	fmt.Printf("Server certificate (%s): %s\n", serverState, paths.ServerCert)
	fmt.Printf("Server key: %s\n", paths.ServerKey)
	return nil
}

// ---

func runInspect(args []string) error {
	var host, ca string
	fs := newFlagSet("inspect", "[options] server.crt")
	fs.StringVar(&host, "host", "", "check that the certificate covers this server `name` or IP address")
	fs.StringVar(&ca, "ca", "", "check that the CA in this PEM `file` signed the certificate")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageError(fs, "exactly one certificate file is expected")
	}

	info, err := upin.InspectServerCert(fs.Arg(0), host, ca)
	if err != nil {
		return err
	}
	fmt.Printf("Subject: %s\n", info.Subject)
	fmt.Printf("Valid until: %s\n", info.NotAfter.Format("2006-01-02"))
	for _, w := range info.Warnings {
		fmt.Printf("Warning: %s\n", w)
	}
	if len(info.Warnings) > 0 {
		return errNegative
	}
	return nil
}

// ---

func runTrustInstall(args []string) error {
	path, err := onePath("trust-install", "ca.crt", args)
	if err != nil {
		return err
	}
	if err := upin.InstallCATrustStore(path); err != nil {
		return err
	}
	fmt.Println("Installed:", path)
	return nil
}

// ---

func runTrustRemove(args []string) error {
	path, err := onePath("trust-remove", "ca.crt", args)
	if err != nil {
		return err
	}
	if err := upin.RemoveCATrustStore(path); err != nil {
		return err
	}
	fmt.Println("Removed:", path)
	return nil
}

// ---

func runTrustStatus(args []string) error {
	path, err := onePath("trust-status", "ca.crt", args)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	if err := upin.CheckCATrusted(path); err != nil {
		fmt.Println("Not trusted:", path)
		fmt.Println("Reason:", err)
		return errNegative
	}
	fmt.Println("Trusted:", path)
	return nil
}

// ---

func runStoreBrowse(args []string) error {
	var ca bool
	fs := newFlagSet("store-browse", "[-ca]")
	fs.BoolVar(&ca, "ca", false, "list certificate authorities able to sign, instead of server certificates")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageError(fs, "unexpected argument: "+fs.Arg(0))
	}

	browse := upin.BrowseCertStore
	if ca {
		browse = upin.BrowseCertStoreCA
	}
	res, err := browse()
	if err != nil {
		return err
	}
	if res == nil {
		fmt.Println("No certificate selected")
		return errNegative
	}
	fmt.Printf("Thumbprint: %s\n", res.Thumbprint)
	fmt.Printf("Subject: %s\n", res.Subject)
	return nil
}
