package update

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestNativePluginLifecycle(t *testing.T) {
	for _, ubuntu := range []bool{false, true} {
		for _, id := range []string{"nginx", "haproxy", "frr"} {
			for _, prior := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/ubuntu=%t/existing=%t", id, ubuntu, prior), func(t *testing.T) {
					plugin := "gfw-" + id
					file := "/var/lib/gfw-update/" + plugin + ".rpm"
					if ubuntu {
						file = strings.TrimSuffix(file, "rpm") + "deb"
					}
					installed := map[string]string{"gfw": "41", "systemd": "1", "other": "1"}
					if prior {
						installed[id] = "2"
					}
					masked, checked := false, false
					pm := packageManager{dir: t.TempDir(), deb: ubuntu}
					pm.run = func(cmd string, args ...string) (string, error) {
						switch {
						case cmd == "/usr/bin/dpkg-query" || cmd == "/usr/bin/rpm" && args[0] == "-qa":
							var s string
							for name, v := range installed {
								s += name + " " + v + " installed\n"
							}
							return s, nil
						case cmd == apt:
							if !slices.Contains(args, "--no-remove") || args[len(args)-1] != file || ubuntu != slices.Contains(args, "--no-install-recommends") {
								t.Fatal(args)
							}
							if args[0] == "-s" {
								checked = true
								plan := "Inst " + plugin + " (1 localhost)\n"
								if !prior {
									plan += "Inst " + id + " (2)\nInst libshared (1)\nInst libowned (1)\nInst libmanual (1)\nInst libupdated (1)\n"
								}
								return plan, nil
							}
							if args[0] != "-y" || !checked || masked == prior {
								t.Fatal(args, masked)
							}
							installed[plugin] = "1"
							if !prior {
								installed[id] = "2"
								for _, lib := range []string{"libshared", "libowned", "libmanual", "libupdated"} {
									installed[lib] = "1"
								}
							}
							return "", nil
						case cmd == systemctl:
							if args[0] == "is-active" {
								return "", nil
							}
							if prior {
								t.Fatalf("touched existing service: %v", args)
							}
							switch args[0] {
							case "mask":
								masked = true
							case "unmask":
								masked = false
							case "disable":
							case "show":
								return map[string]string{"--property=LoadState": "not-found", "--property=ActiveState": "inactive", "--property=UnitFileState": "disabled"}[args[1]], nil
							default:
								t.Fatal(args)
							}
							return "", nil
						case cmd == "/usr/bin/apt-mark":
							return "other\n" + id + "\nlibshared\nlibowned\nlibupdated", nil
						case cmd == "/usr/bin/dpkg" || cmd == "/usr/bin/rpm":
							if (cmd == "/usr/bin/dpkg") != ubuntu {
								t.Fatal(cmd)
							}
							if slices.Contains(args, "libshared") {
								return "", errors.New("needed by other")
							}
							if args[0] == "--no-act" || args[0] == "--test" {
								return "", nil
							}
							for _, name := range args[1:] {
								delete(installed, name)
							}
							return "", nil
						}
						t.Fatal(cmd, args)
						return "", nil
					}
					if _, err := pm.install(id, file); err != nil || masked {
						t.Fatal(err)
					}
					if !prior {
						installed["libupdated"] = "2"
					}
					if _, err := pm.remove(id); err != nil {
						t.Fatal(err)
					}
					if installed[plugin] != "" || (installed[id] != "") != prior || installed["other"] == "" || installed["libowned"] != "" {
						t.Fatal(installed)
					}
					if !prior && (installed["libshared"] == "" || installed["libmanual"] == "" || installed["libupdated"] != "2") {
						t.Fatal(installed)
					}
					if _, err := os.Stat(pm.receipt(id)); !os.IsNotExist(err) {
						t.Fatal(err)
					}
				})
			}
		}
	}
}

func TestNativePluginRefuseUnexpectedPlan(t *testing.T) {
	for _, bad := range []string{"Remv openssh-server", "Purg gfw", "Inst gfw [1] (2)", "Inst -other (1)", "Inst systemd (1)"} {
		if _, e := newDependencies("Inst gfw-nginx (1)\n"+bad, "gfw-nginx", map[string]string{"systemd": "1"}); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestNativePluginOnlyFixedIDsAndIdleUpdater(t *testing.T) {
	for _, tc := range []struct {
		body             string
		pending, running bool
		want             int
	}{
		{`{"id":"other"}`, false, false, 409},
		{`{"id":"nginx","url":"https://example.com/"}`, false, false, 400},
		{`{"id":"nginx"}`, true, false, 409},
		{`{"id":"haproxy"}`, false, true, 409},
	} {
		m := &manager{}
		if tc.pending {
			m.Pending = &transaction{}
		}
		m.pluginTask.Running = tc.running
		r := httptest.NewRequest("POST", "/plugins/install", strings.NewReader(tc.body))
		r.Header.Set("X-GFW-Actor", "admin")
		w := httptest.NewRecorder()
		m.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(w.Code)
		}
	}
}

// The exporter is a unit backed by gfwd. A host Prometheus server, when
// present, is not its engine or dependency and must remain untouched.
func TestExporterPackageLifecycle(t *testing.T) {
	for _, existing := range []bool{false, true} {
		installed := false
		pm := packageManager{dir: t.TempDir(), deb: true}
		pm.run = func(cmd string, args ...string) (string, error) {
			switch cmd {
			case "/usr/bin/dpkg-query":
				text := "gfw 41 installed\n"
				if existing {
					text += "prometheus 3 installed\n"
				}
				if installed {
					text += "gfw-prometheus 41 installed\n"
				}
				return text, nil
			case apt:
				if args[0] == "-s" {
					return "Inst gfw-prometheus (41 local)\n", nil
				}
				installed = true
			case systemctl:
				if strings.Join(args, " ") != "is-active --quiet gfw-prometheus.service" {
					t.Fatal(args)
				}
			case "/usr/bin/dpkg":
				if args[len(args)-1] != "gfw-prometheus" || slices.Contains(args, "prometheus") {
					t.Fatal(args)
				}
				if args[0] == "--remove" {
					installed = false
				}
			default:
				t.Fatal(cmd, args)
			}
			return "", nil
		}
		if _, err := pm.install("prometheus", "/usr/share/gfw/plugins/gfw-prometheus.deb"); err != nil || !installed {
			t.Fatal(err)
		}
		if _, err := pm.remove("prometheus"); err != nil || installed {
			t.Fatal(err)
		}
	}
}

func TestUpgradeKeepsPreviousDependencies(t *testing.T) {
	p := Platform{Target: "ubuntu26.04", Arch: runtime.GOARCH, Build: "1", Version: "0.22.7-dev.42"}
	for _, v := range []string{"0.22.7~dev.42-1.ubuntu26.04", "0.22.7~dev.43-1.ubuntu26.04", "0.22.7~dev.41-1.altp10", "0.22.7~dev.41-1.debian13", "broken"} {
		if ok, _ := pluginUpdate(p, v); ok {
			t.Fatal(v)
		}
	}
	v := "0.22.7~dev.41-1.ubuntu26.04"
	target := "0.22.7~dev.42-1.ubuntu26.04"
	pm := packageManager{deb: true, dir: t.TempDir(), run: func(cmd string, args ...string) (string, error) {
		switch cmd {
		case "/usr/bin/dpkg-query":
			return "gfw " + target + " installed\ngfw-nginx " + v + " installed\nnginx 1 installed\nlib 3 installed", nil
		case apt:
			if args[0] == "-s" {
				return "Inst gfw-nginx [" + v + "] (" + target + " local)", nil
			}
			v = target
		case systemctl:
		default:
			t.Fatal(cmd)
		}
		return "", nil
	}}
	if err := atomic(pm.receipt("nginx"), []byte(`{"nginx":"1","lib":"2"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.applyPackage("nginx", "test.deb", p, true); err != nil {
		t.Fatal(err)
	}
	if deps, e := pm.owned("nginx"); e != nil || len(deps) != 1 || deps["nginx"] != "1" {
		t.Fatal(deps, e)
	}
}

func TestHardwarePluginLifecycle(t *testing.T) {
	for _, ubuntu := range []bool{false, true} {
		for _, id := range []string{"qemu-guest-agent", "open-vm-tools", "nut", "ndpi"} {
			for _, prior := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/ubuntu=%v/preinstalled=%v", id, ubuntu, prior), func(t *testing.T) {
					pm := packageManager{deb: ubuntu, dir: t.TempDir()}
					plugin, engine := "gfw-"+id, pm.engine(id)
					if id == "nut" && ((engine == "nut-client") != ubuntu) {
						t.Fatal(engine)
					}
					installed := map[string]bool{"gfw": true, engine: prior}
					pm.run = func(cmd string, args ...string) (string, error) {
						switch {
						case cmd == "/usr/bin/dpkg-query" || cmd == "/usr/bin/rpm" && args[0] == "-qa":
							var out string
							for name, ok := range installed {
								if ok {
									out += name + " 1 installed\n"
								}
							}
							return out, nil
						case cmd == apt:
							if args[0] == "-s" {
								plan := "Inst " + plugin + " (1 local)"
								if !prior {
									plan += "\nInst " + engine + " (1 os)"
								}
								return plan, nil
							}
							installed[plugin] = true
							installed[engine] = true
						case cmd == systemctl:
							if prior || args[0] == "mask" || args[0] == "is-active" {
								t.Fatal("touched existing service or checked a nonexistent controller", args)
							}
							if args[0] == "show" {
								return map[string]string{"--property=Virtualization": "vmware", "--property=ActiveState": "inactive", "--property=UnitFileState": "disabled"}[args[1]], nil
							}
						case cmd == "/usr/bin/apt-mark":
							return engine, nil
						case cmd == "/usr/bin/dpkg" || cmd == "/usr/bin/rpm":
							if args[0] == "--remove" || args[0] == "-e" {
								for _, n := range args[1:] {
									delete(installed, n)
								}
							}
						default:
							t.Fatal(cmd, args)
						}
						return "", nil
					}
					if _, err := pm.install(id, "/local/"+plugin); err != nil || !installed[plugin] || !installed[engine] {
						t.Fatal(installed, err)
					}
					if _, err := pm.remove(id); err != nil || installed[plugin] || installed[engine] != prior {
						t.Fatal(installed, err)
					}
				})
			}
		}
	}
}

func TestNDPIUse(t *testing.T) {
	yes, no := true, false
	for _, s := range []ndpiUse{{}, {Enabled: true}, {Enabled: true, Required: &yes}, {Enabled: true, Required: &no, Pending: &struct{}{}}} {
		if s.check() == nil {
			t.Fatal("unsafe nDPI removal allowed")
		}
	}
	if err := (ndpiUse{Enabled: true, Required: &no}).check(); err != nil {
		t.Fatal(err)
	}
}
