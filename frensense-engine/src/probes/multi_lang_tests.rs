// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2024-2026 Friehub

//! Frontier 3: Multi-Language Providers (Go and Rust).

use super::*;

#[test]
fn probe_ml_01_go_http_command_injection() {
    let src = r#"
        package main

        import (
            "net/http"
            "os/exec"
        )

        func handler(w http.ResponseWriter, r *http.Request) {
            cmd := r.FormValue("c")
            exec.Command(cmd)
        }
    "#;
    assert_detected(&scan_go(src), "ml_01_go_http_command_injection", "Command");
}

#[test]
#[ignore = "Blind spot: Go channel send and receive dataflow propagation"]
fn probe_ml_02_go_channel_concurrency() {
    let src = r#"
        package main

        import (
            "net/http"
            "os/exec"
        )

        func handler(w http.ResponseWriter, r *http.Request) {
            ch := make(chan string)
            ch <- r.FormValue("c")
            cmd := <-ch
            exec.Command(cmd)
        }
    "#;
    assert_detected(&scan_go(src), "ml_02_go_channel_concurrency", "Command");
}

#[test]
fn probe_ml_03_go_struct_field_flow() {
    let src = r#"
        package main

        import (
            "net/http"
            "os/exec"
        )

        type Payload struct {
            Cmd string
        }

        func handler(w http.ResponseWriter, r *http.Request) {
            p := Payload{Cmd: r.FormValue("c")}
            exec.Command(p.Cmd)
        }
    "#;
    assert_detected(&scan_go(src), "ml_03_go_struct_field_flow", "Command");
}

#[test]
fn probe_ml_04_rust_env_command_unwrap() {
    let src = r#"
        use std::process::Command;

        pub fn test() {
            let cmd = std::env::var("CMD").unwrap();
            Command::new(cmd);
        }
    "#;
    assert_detected(&scan_rust(src), "ml_04_rust_env_command_unwrap", "Command");
}

#[test]
fn probe_ml_05_rust_match_result_flow() {
    let src = r#"
        use std::process::Command;

        pub fn test() {
            let res = std::env::var("CMD");
            match res {
                Ok(cmd) => {
                    Command::new(cmd);
                }
                Err(_) => {}
            }
        }
    "#;
    assert_detected(&scan_rust(src), "ml_05_rust_match_result_flow", "Command");
}

/// A Rust method is an ordinary `function_item` inside an `impl`: its lowered
/// name is bare (`run`), so dispatch on a receiver must resolve through the
/// implementing type recorded at lowering. This is the Rust half of the
/// receiver-attribution fix that gap-01 covered for JS/TS/Python.
#[test]
fn probe_ml_06_rust_impl_method_dispatch() {
    let src = r#"
        use std::process::Command;

        struct Dao;

        impl Dao {
            fn run(&self, cmd: &str) {
                Command::new("sh").arg("-c").arg(cmd).status().unwrap();
            }
        }

        pub fn handler() {
            let cmd = std::env::var("CMD").unwrap();
            let d = Dao;
            d.run(&cmd);
        }
    "#;
    assert_detected(&scan_rust(src), "ml_06_rust_impl_method_dispatch", "arg");
}

/// An associated function names its owner at the call site (`Dao::load`).
/// Rust writes a receiver-less member this way; the call must reach the body
/// so the value it returns carries the taint it read.
#[test]
fn probe_ml_07_rust_associated_call() {
    let src = r#"
        use std::process::Command;

        struct Dao;

        impl Dao {
            fn load() -> String {
                std::env::var("CMD").unwrap()
            }
        }

        pub fn handler() {
            let cmd = Dao::load();
            Command::new("sh").arg("-c").arg(cmd).status().unwrap();
        }
    "#;
    assert_detected(&scan_rust(src), "ml_07_rust_associated_call", "arg");
}

/// In C a struct's function-pointer member is the method: the store names the
/// body that serves `d.run(..)`, which is the C analogue of method dispatch.
#[test]
fn probe_ml_08_c_function_pointer_member() {
    let src = r#"
        #include <stdlib.h>

        struct Dao { void (*run)(const char *); };

        static void dao_run(const char *cmd) { system(cmd); }

        void handler(void) {
            struct Dao d;
            const char *cmd = getenv("CMD");
            d.run = dao_run;
            d.run(cmd);
        }
    "#;
    assert_detected(&scan_c(src), "ml_08_c_function_pointer_member", "system");
}

/// The same C shape with a handler that never uses its argument: the store
/// resolves the body, but no taint reaches `system`, so it must stay quiet.
#[test]
fn probe_ml_09_c_function_pointer_member_clean() {
    let src = r#"
        #include <stdlib.h>

        struct Dao { void (*run)(const char *); };

        static void dao_run(const char *cmd) { (void)cmd; system("true"); }

        void handler(void) {
            struct Dao d;
            const char *cmd = getenv("CMD");
            d.run = dao_run;
            d.run(cmd);
        }
    "#;
    assert_clean(&scan_c(src), "ml_09_c_function_pointer_member_clean");
}
