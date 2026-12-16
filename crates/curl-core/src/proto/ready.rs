//! What a protocol's connect ends in: a [`ConnReady`], made only by a
//! login or by the named absence of one. `Connect::Done` takes it, so a
//! connect that says it is done without having logged in, and without
//! saying why it has no login, does not compile. This module is a leaf
//! of its own so that no other module, the protocols' among them, can
//! make one but through its constructors.

use crate::auth::sasl::Authenticated;

/// A connection its protocol's connect is done with: logged in, or going
/// on without a login for a reason it names. Made only here, by
/// [`ConnReady::authenticated`] from a SASL exchange's success, by
/// [`ConnReady::accepted`] where the server took a clear login, and by
/// [`ConnReady::no_login`] or [`ConnReady::without_login`] where there is
/// none.
///
/// No other module can make one, whatever it says of the login: its one
/// field is private to this module, which has no child but its tests.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ConnReady(How);

/// How the connection came to be ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    /// A SASL exchange ended in the server's word that the login
    /// succeeded.
    Authenticated,
    /// The server took a clear login: FTP's 230, IMAP's `LOGIN`, POP3's
    /// `APOP` or `PASS`, LDAP's simple bind, an SSH user authentication.
    Accepted,
    /// The protocol logs in at no connect of its own.
    NoLogin,
    /// The protocol has a login, and this connection goes on without one,
    /// as C lets it.
    Without(Skipped),
}

/// Why a connection whose protocol has a login goes on without one, as C
/// lets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Skipped {
    /// There is nothing to log in with: no credentials, and no mechanism
    /// that needs none (`Curl_sasl_can_authenticate`, an LDAP connection
    /// with no user after its STARTTLS).
    NoCredentials,
    /// The server offers no login: SMTP's `EHLO` without `AUTH`, or its
    /// `HELO`.
    NotOffered,
    /// The server's greeting says the connection is logged in already
    /// (IMAP's `PREAUTH`).
    Preauthenticated,
}

impl ConnReady {
    /// Logged in by a SASL exchange, as its success shows.
    pub(crate) fn authenticated(_: Authenticated) -> ConnReady {
        ConnReady(How::Authenticated)
    }

    /// Logged in by a clear login the server's reply, read where this is
    /// called, took.
    pub(crate) fn accepted() -> ConnReady {
        ConnReady(How::Accepted)
    }

    /// Ready with no login, the protocol having none at its connect: what
    /// it authenticates with, if anything, goes with its requests (HTTP,
    /// RTSP, MQTT's `CONNECT`, the LDAP bind of `lib/ldap.c`'s).
    pub(crate) fn no_login() -> ConnReady {
        ConnReady(How::NoLogin)
    }

    /// Ready without a login, the protocol having one, for the reason
    /// `why`.
    pub(crate) fn without_login(why: Skipped) -> ConnReady {
        ConnReady(How::Without(why))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Connect;

    /// A login's machine that has not stopped is waited on, whatever
    /// proof it has left already (FTP's, made at its 230, before `PWD`);
    /// once stopped, the connect is done with the proof, taken.
    #[test]
    fn the_connect_is_done_only_once_the_login_stopped_with_its_proof() {
        let mut ready = Some(ConnReady::accepted());
        assert_eq!(Connect::once_logged_in(false, &mut ready), Connect::Waiting);
        assert_eq!(ready, Some(ConnReady::accepted()));
        assert_eq!(
            Connect::once_logged_in(true, &mut ready),
            Connect::Done(ConnReady::accepted())
        );
        assert_eq!(ready, None);
        let mut none = None;
        assert_eq!(Connect::once_logged_in(false, &mut none), Connect::Waiting);
    }

    /// Only this module makes one: the compiler refuses the private
    /// field to any module but this one and its children, so this holds
    /// the two facts that rests on, that the field stays private and that
    /// the module has no child but these tests.
    #[test]
    fn only_this_module_makes_one() {
        let source = include_str!("ready.rs");
        let (code, _) = source
            .split_once("#[cfg(test)]")
            .expect("the tests follow the code");
        assert!(code.contains("\npub(crate) struct ConnReady(How);\n"));
        let child = code.lines().any(|l| {
            let l = l.trim_start();
            l.starts_with("mod ")
                || l.starts_with("pub mod ")
                || (l.starts_with("pub(") && l.contains(" mod "))
        });
        assert!(!child, "a module of its own");
    }

    /// A machine that stops without the proof of a login is a protocol's
    /// path that forgot to make one: loud, never a connect done.
    #[test]
    #[should_panic(expected = "a login that stopped left its proof")]
    fn a_login_stopped_without_its_proof_is_never_done() {
        let _ = Connect::once_logged_in(true, &mut None);
    }
}
