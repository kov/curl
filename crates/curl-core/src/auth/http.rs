//! Authenticating HTTP requests (`lib/http.c`'s `Curl_http_output_auth`,
//! `Curl_http_input_auth` and `Curl_http_auth_act`): Basic, Bearer and
//! Digest, with a request's credentials (`super::creds`), sent at once or
//! once a server's challenge asks for it; to the origin, and to an HTTP
//! proxy a request goes through. Sans-IO: HTTP/1's head parser reads the
//! challenges into it, and the driver asks it what to send.

use curl_alloc::OutOfMemory;

use super::creds::{Secret, copy};
use super::digest::{Digest, DigestError};
use super::digest_sspi::{self, Refused, SspiDigest, SspiDigestNote};
use super::gate::OriginTrusted;
use crate::conn::Peer;
use crate::multi::state::Origin;
use crate::options::{AuthMethods, ProxyGeneration};
use crate::sspi::Sspi;

/// Authenticating over a handle's transfers, with the origin and with the
/// HTTP proxy (C's `state.authhost` and `state.authproxy`), and whether
/// either went wrong (`state.authproblem`), which stops both.
#[derive(Debug, Default)]
pub(crate) struct Auth {
    host: PeerAuth,
    proxy: PeerAuth,
    /// The proxy setting `proxy` belongs to: what was picked for one
    /// proxy is not for the next.
    proxy_generation: ProxyGeneration,
    /// The credentials were refused, or none fit the challenge.
    problem: bool,
}

/// Which peer a request authenticates with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    Host,
    Proxy,
}

impl Auth {
    /// A transfer starts, wanting `host` of the origin and `proxy` of the
    /// proxy (`Curl_pretransfer`), under the proxy setting `generation`:
    /// under another than the last transfer's, the proxy's method and
    /// Digest state are forgotten, as C's `changeproxy` forgets them when
    /// the proxy is set, so no credentials go to a new proxy before it
    /// asks.
    pub(crate) fn start(
        &mut self,
        host: AuthMethods,
        proxy: AuthMethods,
        generation: ProxyGeneration,
    ) {
        self.problem = false;
        if generation != self.proxy_generation {
            self.proxy = PeerAuth::default();
            self.proxy_generation = generation;
        }
        self.host.start(host);
        // A signature is never a proxy's: asked of one, it is as a method
        // not implemented (`output_auth_headers`).
        let signatures = AuthMethods::AWS_SIGV4 | AuthMethods::HTTPSIG;
        let proxy = if (proxy & signatures).is_empty() {
            proxy
        } else {
            (proxy & !signatures) | AuthMethods::OTHER
        };
        self.proxy.start(proxy);
    }

    /// Negotiate is the method in use with the origin
    /// (`authhost.picked == CURLAUTH_NEGOTIATE`).
    pub(crate) fn host_picks_negotiate(&self) -> bool {
        self.host.picked_negotiate()
    }

    /// The methods the transfer may use with the origin
    /// (`authhost.want`).
    pub(crate) fn host_want(&self) -> AuthMethods {
        self.host.want
    }

    /// Negotiate is the method in use with the proxy
    /// (`authproxy.picked == CURLAUTH_NEGOTIATE`).
    pub(crate) fn proxy_picks_negotiate(&self) -> bool {
        self.proxy.picked_negotiate()
    }

    /// The methods the transfer may use with the proxy
    /// (`authproxy.want`).
    pub(crate) fn proxy_want(&self) -> AuthMethods {
        self.proxy.want
    }

    /// Authenticating went wrong, and stops (`state.authproblem`).
    pub(crate) fn problem(&self) -> bool {
        self.problem
    }

    /// Whether the proxy offered methods not picked from, these
    /// challenges among them (`authproxy.avail`).
    pub(crate) fn proxy_offers(&self, challenges: &Challenges) -> bool {
        !challenges.open.unwrap_or(self.proxy.avail).is_empty()
    }

    pub(crate) fn side(&mut self, side: Side) -> &mut PeerAuth {
        match side {
            Side::Host => &mut self.host,
            Side::Proxy => &mut self.proxy,
        }
    }

    /// What a request asks of its response's challenges: with these
    /// credentials for the origin, and for the proxy, each kept with its
    /// peer; Digest is SSPI's where `sspi` says the handle has it.
    pub(crate) fn asked(
        &self,
        host: (Option<Secret<'_>>, &Peer),
        proxy: (Option<Secret<'_>>, &Peer),
        probe: bool,
        get_or_head: bool,
        sspi: bool,
        hashes: crate::tls::Hashes,
    ) -> AuthAsked {
        AuthAsked {
            host: self.host.asked(host.0, host.1, sspi, hashes),
            proxy: self.proxy.asked(proxy.0, proxy.1, sspi, hashes),
            probe,
            get_or_head,
            problem: self.problem,
        }
    }

    /// What a response offered, and what its challenges led to
    /// (`Curl_http_auth_act`): the origin's kept for `origin`, the
    /// proxy's for `proxy`, a Digest challenge for `sspi` where it was
    /// read for it.
    pub(crate) fn apply(
        &mut self,
        act: &AuthAct,
        offered: Offered,
        origin: &Peer,
        proxy: &Peer,
        sspi: Option<&'static dyn Sspi>,
    ) -> Result<(), OutOfMemory> {
        self.problem = act.problem;
        self.host
            .apply(act.picked, act.done, offered.host, origin, sspi)?;
        self.proxy
            .apply(act.proxy_picked, false, offered.proxy, proxy, sspi)
    }
}

/// Authenticating with one peer, over a handle's transfers.
#[derive(Debug, Default)]
pub(crate) struct PeerAuth {
    /// The methods the transfer may use.
    want: AuthMethods,
    /// The peer the methods in `picked` and `avail` were offered by and
    /// picked for (`authhost_origin`, `authproxy_peer`): a request to
    /// another forgets them first ([`PeerAuth::tie`]).
    of: Option<Origin>,
    /// The method chosen. Kept from one transfer to the next, as the
    /// handle keeps it.
    picked: Picked,
    /// Authenticating is as far as it goes.
    done: bool,
    /// The last Digest challenge read (C's `state.digest`), in memory of
    /// its own: made only where a server asks for Digest.
    digest: Option<Box<ForPeer<DigestKind>>>,
    /// The methods offered and not yet picked from (`avail`): a response
    /// whose challenges are not acted on leaves them for the next, of
    /// this transfer or a later one.
    avail: AuthMethods,
}

/// The method chosen (C's `picked`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Picked {
    /// None yet: the wanted set stands in until a server asks.
    #[default]
    NotYet,
    /// The wanted set, before a server asks; the one method, after.
    Methods(AuthMethods),
    /// A server asked and nothing wanted fits (`CURLAUTH_PICKNONE`):
    /// nothing goes until the next transfer.
    Nothing,
}

impl Picked {
    fn methods(self) -> AuthMethods {
        match self {
            Picked::Methods(m) => m,
            Picked::NotYet | Picked::Nothing => AuthMethods::NONE,
        }
    }
}

use keyed::ForPeer;
pub(crate) use keyed::Restarted;

/// What is kept for one peer, reached only by naming it.
mod keyed {
    use curl_alloc::{OutOfMemory, try_box};

    use crate::auth::creds::{Answered, Secret};
    use crate::conn::Peer;

    /// Why what was kept started over as it was asked for
    /// (`digest_flush_stale`'s two lines).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Restarted {
        /// Kept for no peer, or for another than the one asked for.
        Peer,
        /// Last answered with other credentials.
        Credentials,
    }

    /// The peer a value is kept for, and the credentials it was last
    /// answered with (`digest_flush_stale`): asked of for any other peer
    /// it starts over, and other credentials start it over. The peer is
    /// kept from the first ask, a value or not, as C links its `origin`.
    /// Its fields are this module's, so no reader reaches the value
    /// without naming its peer.
    #[derive(Debug)]
    pub(super) struct ForPeer<T> {
        peer: Peer,
        answered: Option<Answered>,
        value: Option<T>,
    }

    impl<T> ForPeer<T> {
        /// `value`, kept for `peer`, answered with nothing yet.
        pub(super) fn new(peer: &Peer, value: T) -> Result<Box<ForPeer<T>>, OutOfMemory> {
            try_box(ForPeer {
                peer: peer.try_clone()?,
                answered: None,
                value: Some(value),
            })
        }

        /// The value in `slot`, to answer `peer` with `credentials`, which
        /// it is then answered with, and why it started over: kept for
        /// no peer or another, `slot` is then kept for `peer` with nothing
        /// in it; answered with other credentials, what it held is gone.
        pub(super) fn for_peer<'s>(
            slot: &'s mut Option<Box<ForPeer<T>>>,
            peer: &Peer,
            credentials: Secret<'_>,
        ) -> Result<(Option<&'s mut T>, Option<Restarted>), OutOfMemory> {
            let restarted = match slot.as_deref() {
                Some(kept) if kept.peer != *peer => Some(Restarted::Peer),
                None => Some(Restarted::Peer),
                Some(kept)
                    if kept
                        .answered
                        .as_ref()
                        .is_some_and(|a| !credentials.answers_as(a)) =>
                {
                    Some(Restarted::Credentials)
                }
                Some(_) => None,
            };
            let answered = credentials.answered()?;
            let kept = match (restarted, slot) {
                (Some(Restarted::Peer), slot) => slot.insert(try_box(ForPeer {
                    peer: peer.try_clone()?,
                    answered: None,
                    value: None,
                })?),
                (_, Some(kept)) => kept,
                (_, None) => unreachable!("a slot of no peer starts over"),
            };
            if restarted == Some(Restarted::Credentials) {
                kept.value = None;
            }
            kept.answered = Some(answered);
            Ok((kept.value.as_mut(), restarted))
        }

        /// The value in `slot`, if it was kept for `peer`.
        pub(super) fn holds_for<'s>(
            slot: &'s Option<Box<ForPeer<T>>>,
            peer: &Peer,
        ) -> Option<&'s T> {
            slot.as_ref()
                .filter(|kept| kept.peer == *peer)
                .and_then(|kept| kept.value.as_ref())
        }
    }
}

/// Digest, the core's or SSPI's.
#[derive(Debug)]
enum DigestKind {
    Own(Digest),
    Sspi(SspiDigest),
}

impl DigestKind {
    /// A challenge to answer: a nonce, or SSPI's challenge.
    fn answerable(&self) -> bool {
        match self {
            DigestKind::Own(d) => d.has_nonce(),
            DigestKind::Sspi(d) => d.has_challenge(),
        }
    }
}

/// What a request is, for its credentials to answer.
#[derive(Debug)]
pub(crate) struct AuthRequest<'r> {
    /// Whether the peer is the origin or the proxy.
    pub(crate) side: Side,
    /// The peer authenticated with.
    pub(crate) origin: &'r Origin,
    /// The method picked for another origin is used with this one too
    /// ([`CredentialGate::pick_follows`]).
    ///
    /// [`CredentialGate::pick_follows`]: super::gate::CredentialGate::pick_follows
    pub(crate) pick_follows: bool,
    /// The method as the request line names it.
    pub(crate) method: &'r [u8],
    /// The path and query, as the URL holds them.
    pub(crate) uri: &'r [u8],
    pub(crate) get_or_head: bool,
    /// What the application set for the first origin may go to this
    /// one (`Curl_auth_allowed_to_host`).
    pub(crate) trusted: Option<OriginTrusted>,
}

/// What a request sends to authenticate.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Output {
    /// The method whose `Authorization` goes, and what follows its name.
    pub(crate) header: Option<(AuthMethods, Vec<u8>)>,
    /// The method in use, though it may send nothing yet, for the report
    /// (`info.httpauthpicked`).
    pub(crate) used: AuthMethods,
    /// The request goes without its body, a probe for a method that
    /// takes more than one (`req.authneg`).
    pub(crate) probe: bool,
    /// Negotiate is to be sent, with the connection's context: what it
    /// sends, and whether it is done, are the connection's to decide
    /// (`Curl_output_negotiate`), and `negotiated` to be told.
    pub(crate) negotiate: bool,
}

/// Why a request's authentication could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutputError {
    OutOfMemory,
    /// No random bytes for Digest's client nonce.
    Random,
    /// SSPI refused Digest's credentials (`CURLE_LOGIN_DENIED`).
    LoginDenied,
    /// SSPI's Digest failed otherwise (`CURLE_AUTH_ERROR`).
    AuthError,
}

impl From<Refused> for OutputError {
    fn from(r: Refused) -> Self {
        match r {
            Refused::OutOfMemory => OutputError::OutOfMemory,
            Refused::LoginDenied => OutputError::LoginDenied,
            Refused::AuthError => OutputError::AuthError,
        }
    }
}

/// What Digest said while a request's authentication was made, to be
/// traced as C traces it, in order: why what it kept started over, then
/// what SSPI's said.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DigestSaid {
    restarted: Option<Restarted>,
    notes: [Option<SspiDigestNote>; 2],
}

impl DigestSaid {
    fn push(&mut self, note: SspiDigestNote) {
        if let Some(free) = self.notes.iter_mut().find(|n| n.is_none()) {
            *free = Some(note);
        }
    }

    /// Why Digest's state started over as it was asked for, if it did.
    pub(crate) fn restarted(&self) -> Option<Restarted> {
        self.restarted
    }

    pub(crate) fn notes(self) -> impl Iterator<Item = SspiDigestNote> {
        self.notes.into_iter().flatten()
    }
}

impl From<OutOfMemory> for OutputError {
    fn from(_: OutOfMemory) -> Self {
        OutputError::OutOfMemory
    }
}

impl PeerAuth {
    /// Authenticating is as far as it goes: a tunnel is up through the
    /// proxy (`H1_TUNNEL_ESTABLISHED`).
    pub(crate) fn finish(&mut self) {
        self.done = true;
    }

    /// A transfer starts, wanting `want`.
    fn start(&mut self, want: AuthMethods) {
        self.want = want;
        let kept = self.picked.methods() & want;
        self.picked = if kept.is_empty() {
            Picked::NotYet
        } else {
            Picked::Methods(kept)
        };
    }

    /// The next request goes to `peer`: what another offered, and the
    /// method picked of it, are forgotten, so that `peer` is asked before
    /// it is sent a login by a method that shows it; unless the pick
    /// `follows` the transfer from one origin to the next
    /// (`auth_tie_to_peer`).
    pub(crate) fn tie(&mut self, peer: &Origin, follows: bool) {
        if self.of.as_ref().is_some_and(|of| **of == **peer) {
            return;
        }
        if !follows {
            self.picked = Picked::NotYet;
            self.avail = AuthMethods::NONE;
        }
        self.of = Some(peer.clone());
    }

    /// What `request`, with `credentials`, sends to authenticate with
    /// the peer (`Curl_http_output_auth`, `output_auth_headers`).
    /// `custom` says the application sends its own Authorization, which
    /// Basic and Bearer do not replace; Digest goes beside it, as C's
    /// does. `random` makes Digest's client nonce; what SSPI's Digest
    /// says on the way goes to `said`.
    pub(crate) fn output(
        &mut self,
        credentials: Option<Secret<'_>>,
        custom: bool,
        request: &AuthRequest<'_>,
        random: impl FnOnce(&mut [u8; 12]) -> Result<(), ()>,
        said: &mut DigestSaid,
    ) -> Result<Output, OutputError> {
        self.tie(request.origin, request.pick_follows);
        // A message signature signs with its own key, and Negotiate with
        // the library's credentials, credentials or not
        // (`Curl_http_output_auth`).
        if credentials.is_none()
            && !self.want.contains(AuthMethods::HTTPSIG)
            && !self.want.contains(AuthMethods::NEGOTIATE)
        {
            self.done = true;
            return Ok(Output {
                header: None,
                used: AuthMethods::NONE,
                probe: false,
                negotiate: false,
            });
        }
        if !self.want.is_empty() && self.picked == Picked::NotYet {
            // Before a server asks: one method wanted is used at once.
            self.picked = Picked::Methods(self.want);
        }
        // Whether the method is in use, and what it sends.
        let (active, value) = match (self.picked.methods().single(), credentials) {
            (Some(AuthMethods::BASIC), credentials) => {
                self.done = true;
                let value = match credentials.filter(|_| !custom) {
                    Some(credentials) => credentials.basic()?,
                    None => None,
                };
                (value.is_some(), value)
            }
            (Some(AuthMethods::BEARER), credentials) => {
                self.done = true;
                let value = match credentials.filter(|c| !custom && c.has_bearer()) {
                    Some(credentials) => Some(copy(credentials.bearer())?),
                    None => None,
                };
                (value.is_some(), value)
            }
            // Signed where the request is made, and only for an origin
            // the application's settings may go to; never more than once.
            (Some(AuthMethods::HTTPSIG), _) => {
                self.done = true;
                (request.trusted.is_some(), None)
            }
            // Signed where the request is made, unless the application
            // sends its own Authorization; never more than once.
            (Some(AuthMethods::AWS_SIGV4), _) => {
                self.done = true;
                (true, None)
            }
            (Some(AuthMethods::DIGEST), Some(credentials)) => {
                // In use from the start; done once a challenge is answered.
                let value = self.answer_digest(credentials, request, random, said)?;
                self.done = value.is_some();
                (true, value)
            }
            // Neither beside the application's own Authorization nor to an
            // origin the application's settings may not go to, and to a
            // proxy, not beside its own Proxy-Authorization; else the
            // connection's context says.
            (Some(AuthMethods::NEGOTIATE), _) => {
                if custom || (request.side == Side::Host && request.trusted.is_none()) {
                    self.done = true;
                    (false, None)
                } else {
                    return Ok(Output {
                        header: None,
                        used: AuthMethods::NONE,
                        probe: false,
                        negotiate: true,
                    });
                }
            }
            _ => (false, None),
        };
        let picked = self.picked.methods();
        Ok(Output {
            header: value.map(|v| (picked, v)),
            used: if active { picked } else { AuthMethods::NONE },
            // A method that takes more than one request, not done, probes
            // without the body.
            probe: active && !self.done && !request.get_or_head,
            negotiate: false,
        })
    }

    /// What Negotiate sends, the connection's context having made it
    /// (`Curl_output_negotiate`), and whether authenticating is done.
    pub(crate) fn negotiated(
        &mut self,
        header: Option<Vec<u8>>,
        done: bool,
        get_or_head: bool,
    ) -> Output {
        self.done = done;
        Output {
            header: header.map(|v| (AuthMethods::NEGOTIATE, v)),
            used: AuthMethods::NEGOTIATE,
            probe: !done && !get_or_head,
            negotiate: false,
        }
    }

    /// Negotiate is the method in use (`picked == CURLAUTH_NEGOTIATE`).
    pub(crate) fn picked_negotiate(&self) -> bool {
        self.picked.methods() == AuthMethods::NEGOTIATE
    }

    /// The `Authorization: Digest` value answering the challenge kept for
    /// `request`'s origin, if one with a nonce is (`Curl_output_digest`);
    /// by SSPI, where it is the handle's, which says what it says to
    /// `said`.
    fn answer_digest(
        &mut self,
        credentials: Secret<'_>,
        request: &AuthRequest<'_>,
        random: impl FnOnce(&mut [u8; 12]) -> Result<(), ()>,
        said: &mut DigestSaid,
    ) -> Result<Option<Vec<u8>>, OutputError> {
        let (kept, restarted) = ForPeer::for_peer(&mut self.digest, request.origin, credentials)?;
        said.restarted = restarted;
        let Some(kept) = kept else {
            return Ok(None);
        };
        if !kept.answerable() {
            return Ok(None);
        }
        let digest = match kept {
            DigestKind::Own(digest) => digest,
            DigestKind::Sspi(digest) => {
                let value = digest_sspi::respond(
                    digest,
                    credentials,
                    request.method,
                    request.uri,
                    &mut |n| said.push(n),
                )?;
                return Ok(Some(value));
            }
        };
        let value = digest
            .response(
                credentials.user(),
                credentials.password(),
                request.method,
                request.uri,
                random,
            )
            .map_err(|e| match e {
                super::digest::Unmade::OutOfMemory => OutputError::OutOfMemory,
                super::digest::Unmade::Random => OutputError::Random,
            })?;
        Ok(Some(value))
    }

    /// What a request to `origin` asks of its response's challenges,
    /// Digest SSPI's if `sspi`, as in C's Windows build
    /// (`lib/vauth/digest_sspi.c`), else the core's with the build's
    /// `hashes`.
    fn asked(
        &self,
        credentials: Option<Secret<'_>>,
        origin: &Peer,
        sspi: bool,
        hashes: crate::tls::Hashes,
    ) -> PeerAsked {
        PeerAsked {
            want: self.want,
            picked: self.picked.methods(),
            credentials: credentials.is_some(),
            user_or_password: credentials.is_some_and(|c| c.has_user_or_password()),
            bearer: credentials.is_some_and(|c| c.has_bearer()),
            done: self.done,
            avail: self.avail,
            digest_nonce: ForPeer::holds_for(&self.digest, origin)
                .is_some_and(DigestKind::answerable),
            sspi_digest: sspi,
            hashes,
        }
    }

    /// What a response from `origin` offered, the method it led to pick
    /// and whether authenticating is done. A Digest challenge read
    /// replaces the one kept, refused or not, as C's does
    /// (`Curl_input_digest`).
    fn apply(
        &mut self,
        picked: Option<AuthMethods>,
        done: bool,
        challenges: Challenges,
        origin: &Peer,
        sspi: Option<&'static dyn Sspi>,
    ) -> Result<(), OutOfMemory> {
        if let Some(picked) = picked {
            self.picked = if picked.is_empty() {
                Picked::Nothing
            } else {
                Picked::Methods(picked)
            };
        }
        self.done |= done;
        // A pick takes from what was open, and leaves nothing open.
        self.avail = match picked {
            Some(_) => AuthMethods::NONE,
            None => challenges.open.unwrap_or(self.avail),
        };
        if let Some(digest) = challenges.digest {
            let digest = match digest {
                DigestRead::Own(digest) => DigestKind::Own(digest),
                DigestRead::Sspi(challenge) => DigestKind::Sspi(SspiDigest::new(
                    sspi.expect("read for SSPI where the handle has it"),
                    challenge,
                )),
            };
            self.digest = Some(ForPeer::new(origin, digest)?);
        }
        Ok(())
    }
}

/// What a request knows of authenticating, for its response to act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthAsked {
    pub(crate) host: PeerAsked,
    pub(crate) proxy: PeerAsked,
    /// The request went without its body (`req.authneg`).
    probe: bool,
    get_or_head: bool,
    problem: bool,
}

/// What a request knows of authenticating with one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PeerAsked {
    want: AuthMethods,
    picked: AuthMethods,
    /// The request has credentials, empty ones too.
    credentials: bool,
    user_or_password: bool,
    bearer: bool,
    done: bool,
    /// The methods offered before and not picked from.
    avail: AuthMethods,
    /// A Digest nonce from the peer was answered already: by SSPI, a
    /// challenge was.
    digest_nonce: bool,
    /// Digest is SSPI's: a challenge is kept as it came.
    sspi_digest: bool,
    /// The hashes the build has: a Digest challenge whose algorithm it
    /// lacks is passed over.
    hashes: crate::tls::Hashes,
}

impl PeerAsked {
    /// The method picked, or the methods wanted before one is.
    pub(crate) fn picked(&self) -> AuthMethods {
        self.picked
    }

    /// Without credentials, wanting nothing.
    pub(crate) const DEFAULT: PeerAsked = PeerAsked {
        want: AuthMethods::NONE,
        picked: AuthMethods::NONE,
        credentials: false,
        user_or_password: false,
        bearer: false,
        done: false,
        avail: AuthMethods::NONE,
        digest_nonce: false,
        sspi_digest: false,
        hashes: crate::tls::Hashes::NONE,
    };
}

impl AuthAsked {
    /// A request without credentials, wanting nothing.
    pub(crate) const DEFAULT: AuthAsked = AuthAsked {
        host: PeerAsked::DEFAULT,
        proxy: PeerAsked::DEFAULT,
        probe: false,
        get_or_head: true,
        problem: false,
    };

    /// The request went without its body (`req.authneg`).
    pub(crate) fn probe(&self) -> bool {
        self.probe
    }
}

impl Default for AuthAsked {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What a response's challenges offered: a 401's the origin's, a 407's
/// the proxy's.
#[derive(Debug, Default)]
pub(crate) struct Offered {
    pub(crate) host: Challenges,
    pub(crate) proxy: Challenges,
}

impl Offered {
    /// One peer's challenges.
    pub(crate) fn of(&mut self, side: Side) -> &mut Challenges {
        match side {
            Side::Host => &mut self.host,
            Side::Proxy => &mut self.proxy,
        }
    }
}

/// What the challenges of a response offered (`Curl_http_input_auth`).
#[derive(Debug, Default)]
pub(crate) struct Challenges {
    /// The methods offered and still open, those left from before among
    /// them: a refusal closes them all (C's `avail`). None until a
    /// challenge is read.
    open: Option<AuthMethods>,
    /// Every method offered, for the report (`info.httpauthavail`).
    pub(crate) offered: AuthMethods,
    /// The credentials were refused, or a challenge could not be read.
    refused: bool,
    /// The Digest challenge, read whether or not Digest is wanted; none
    /// where SSPI's refused one, which leaves what was kept.
    digest: Option<DigestRead>,
    /// A Negotiate challenge was taken into the connection's context: the
    /// request is made again, whatever else the response leads to
    /// (`auth_spnego`'s `newurl`).
    negotiated: bool,
    /// A Negotiate challenge taken cleared what went wrong before it, in
    /// this response or an earlier one of the transfer (`authproblem =
    /// FALSE`): only a refusal after it stands.
    cleared: bool,
}

/// A Digest challenge read: the core's, or, by SSPI, as it came (none
/// for one that could not be read).
#[derive(Debug)]
enum DigestRead {
    Own(Digest),
    Sspi(Option<Vec<u8>>),
}

/// What C says as it reads one challenge line, in order (`infof`): at
/// most `HEARD` notes, any more left unsaid, so that a line cannot make
/// the head's notes grow without bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Heard([Option<HeardNote>; HEARD]);

const HEARD: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeardNote {
    /// "<method> authentication problem, ignoring."
    Problem(AuthMethods),
    /// A second Digest challenge in one response.
    DuplicateDigest,
    /// A Digest challenge whose algorithm the build lacks: passed over.
    UnusableDigest,
}

impl Heard {
    fn push(&mut self, note: HeardNote) {
        if let Some(free) = self.0.iter_mut().find(|n| n.is_none()) {
            *free = Some(note);
        }
    }

    pub(crate) fn notes(self) -> impl Iterator<Item = HeardNote> {
        self.0.into_iter().flatten()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0[0].is_none()
    }
}

impl Challenges {
    /// A `WWW-Authenticate:` or `Proxy-Authenticate:` value, its methods
    /// one after another, separated by commas; what C says of it.
    pub(crate) fn read(
        &mut self,
        mut value: &[u8],
        asked: &PeerAsked,
    ) -> Result<Heard, OutOfMemory> {
        let mut heard = Heard::default();
        let mut open = self.open(asked);
        while !value.is_empty() {
            if names(value, AuthMethods::DIGEST.name()) {
                self.digest_challenge(value, asked, &mut open, &mut heard)?;
            }
            if names(value, AuthMethods::NEGOTIATE.name()) {
                // Answered where the head is read, with the connection's
                // context (`auth_spnego`): offered, and never refused here.
                self.offered = self.offered | AuthMethods::NEGOTIATE;
                open = open | AuthMethods::NEGOTIATE;
            }
            for method in [AuthMethods::BASIC, AuthMethods::BEARER] {
                if names(value, method.name()) {
                    self.offered = self.offered | method;
                    open = open | method;
                    if asked.picked == method {
                        // Asked for and offered again anyway: refused.
                        open = AuthMethods::NONE;
                        self.refused = true;
                        heard.push(HeardNote::Problem(method));
                    }
                }
            }
            let Some(comma) = value.iter().position(|&b| b == b',') else {
                break;
            };
            value = &value[comma + 1..];
            let blanks = value
                .iter()
                .take_while(|&&b| b == b' ' || b == b'\t')
                .count();
            value = &value[blanks..];
        }
        self.open = Some(open);
        Ok(heard)
    }

    /// The credentials were refused, or a challenge could not be read.
    pub(crate) fn refused(&self) -> bool {
        self.refused
    }

    /// Authenticating went wrong with what the response says
    /// (`authproblem`).
    pub(crate) fn refuse(&mut self) {
        self.refused = true;
    }

    /// A Negotiate challenge of this response was answered (`auth_spnego`):
    /// taken into the context, `ok`, the request is made again and what
    /// went wrong before is cleared; else authenticating went wrong.
    pub(crate) fn negotiate_answered(&mut self, ok: bool) {
        if ok {
            self.negotiated = true;
            self.cleared = true;
            self.refused = false;
        } else {
            self.refused = true;
        }
    }

    /// The Negotiate challenges of one line answered in order: whether
    /// any was taken into the context, and whether the last was.
    pub(crate) fn negotiate_line_answered(&mut self, any: bool, last: bool) {
        if any {
            self.negotiate_answered(true);
        }
        if !last {
            self.negotiate_answered(false);
        }
    }

    /// The methods open: those left from before, until a challenge is
    /// read.
    fn open(&self, asked: &PeerAsked) -> AuthMethods {
        self.open.unwrap_or(asked.avail)
    }

    /// `Digest` and what follows it to the line's end (`auth_digest`,
    /// `Curl_input_digest`): read only if Digest is not open already,
    /// though it was offered before this response, as C's `avail` has it.
    fn digest_challenge(
        &mut self,
        value: &[u8],
        asked: &PeerAsked,
        open: &mut AuthMethods,
        heard: &mut Heard,
    ) -> Result<(), OutOfMemory> {
        if open.contains(AuthMethods::DIGEST) {
            self.offered = self.offered | AuthMethods::DIGEST;
            heard.push(HeardNote::DuplicateDigest);
            return Ok(());
        }
        let rest = &value[AuthMethods::DIGEST.name().len()..];
        if asked.sspi_digest {
            self.offered = self.offered | AuthMethods::DIGEST;
            *open = *open | AuthMethods::DIGEST;
            // Kept as it came, the blanks after the name passed; one
            // after another a refusal unless stale, which keeps the first.
            let read = match rest.first() {
                Some(b' ' | b'\t') => {
                    let rest = super::digest::skip_blanks(rest);
                    digest_sspi::decode(rest, asked.digest_nonce)?.map(Some)
                }
                _ => Some(None),
            };
            if !read.as_ref().is_some_and(Option::is_some) {
                self.refused = true;
                heard.push(HeardNote::Problem(AuthMethods::DIGEST));
            }
            self.digest = read.map(DigestRead::Sspi);
            return Ok(());
        }
        let read = match rest.first() {
            // The blanks are passed as those between pairs are.
            Some(b' ' | b'\t') => Digest::decode(rest, asked.hashes),
            // Nothing after the name, or a comma: no challenge.
            _ => Err(DigestError::Bad),
        };
        // An algorithm the build lacks: not offered, the challenge
        // forgotten, so that a Digest one after it is read
        // (`CURLE_NOT_BUILT_IN`, upstream 397689396f).
        if read.as_ref().err() == Some(&DigestError::Unusable) {
            heard.push(HeardNote::UnusableDigest);
            self.digest = Some(DigestRead::Own(Digest::default()));
            return Ok(());
        }
        self.offered = self.offered | AuthMethods::DIGEST;
        *open = *open | AuthMethods::DIGEST;
        // A challenge refused leaves nothing of itself (DIVERGENCE.md);
        // a new nonce after one answered, not called stale, refuses the
        // credentials, not the challenge, which is kept, as C keeps it:
        // the application answers it with others (test 2027).
        let digest = match read {
            Ok(digest) => {
                if asked.digest_nonce && !digest.stale() {
                    self.refused = true;
                    heard.push(HeardNote::Problem(AuthMethods::DIGEST));
                }
                digest
            }
            Err(DigestError::OutOfMemory) => return Err(OutOfMemory),
            Err(DigestError::Bad | DigestError::Unusable) => {
                self.refused = true;
                heard.push(HeardNote::Problem(AuthMethods::DIGEST));
                Digest::default()
            }
        };
        self.digest = Some(DigestRead::Own(digest));
        Ok(())
    }
}

/// Whether `value` starts with the method `name`, not followed by a
/// letter or digit (`authcmp`).
fn names(value: &[u8], name: &str) -> bool {
    let name = name.as_bytes();
    value.len() >= name.len()
        && value[..name.len()].eq_ignore_ascii_case(name)
        && !value.get(name.len()).is_some_and(u8::is_ascii_alphanumeric)
}

/// What follows each `Negotiate` a challenge `value` offers, its blanks
/// passed: the rest of the value, whatever else it offers after, as C
/// hands it on (`auth_spnego`, `Curl_input_negotiate`).
pub(crate) fn negotiate_challenges(mut value: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        while !value.is_empty() {
            let here = value;
            match value.iter().position(|&b| b == b',') {
                Some(comma) => {
                    value = &value[comma + 1..];
                    let blanks = value
                        .iter()
                        .take_while(|&&b| b == b' ' || b == b'\t')
                        .count();
                    value = &value[blanks..];
                }
                None => value = &[],
            }
            if names(here, AuthMethods::NEGOTIATE.name()) {
                let rest = &here[AuthMethods::NEGOTIATE.name().len()..];
                let blanks = rest
                    .iter()
                    .take_while(|&&b| b == b' ' || b == b'\t')
                    .count();
                return Some(&rest[blanks..]);
            }
        }
        None
    })
}

/// What a final response leads to, once its head is in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuthAct {
    /// The method chosen for the origin, none if none fits, when one was
    /// chosen.
    pub(crate) picked: Option<AuthMethods>,
    /// The method chosen for the proxy, as `picked`.
    pub(crate) proxy_picked: Option<AuthMethods>,
    pub(crate) problem: bool,
    /// The request is made again, its body not delivered.
    pub(crate) reload: bool,
    pub(crate) done: bool,
    /// A Negotiate challenge was taken into the connection's context: the
    /// request is made again even with no method picked, or with
    /// authenticating gone wrong (`auth_spnego`'s `newurl`).
    pub(crate) negotiated: bool,
}

impl AuthAct {
    /// What a response with `code` offering `offered` leads to, for a
    /// request that asked `asked` (`Curl_http_auth_act`, `pickoneauth`):
    /// a 401 picks a method for the origin, a 407 for the proxy, and a
    /// probe let through for both.
    pub(crate) fn of(code: u16, offered: &Offered, asked: &AuthAsked) -> AuthAct {
        let cleared = offered.host.cleared || offered.proxy.cleared;
        let mut act = AuthAct {
            problem: (asked.problem && !cleared) || offered.host.refused || offered.proxy.refused,
            negotiated: offered.host.negotiated || offered.proxy.negotiated,
            ..AuthAct::default()
        };
        if act.problem {
            return act;
        }
        let probed = asked.probe && code < 300;
        if asked.host.credentials && (code == 401 || probed) {
            let picked = pick(&offered.host, &asked.host, asked.host.bearer);
            act.picked = Some(picked);
            act.problem |= picked.is_empty();
        }
        if asked.proxy.credentials && (code == 407 || probed) {
            // Never Bearer, whatever was offered.
            let picked = pick(&offered.proxy, &asked.proxy, false);
            act.proxy_picked = Some(picked);
            act.problem |= picked.is_empty();
        }
        act.reload = [act.picked, act.proxy_picked]
            .iter()
            .any(|p| p.is_some_and(|p| !p.is_empty()));
        // A probe let through without a method picked is made again
        // with its body, authenticating with the origin as far as it
        // goes.
        if !act.reload && code < 300 && !asked.host.done && asked.probe && !asked.get_or_head {
            act.reload = true;
            act.done = true;
        }
        act
    }

    /// The request is made again: a method was picked, a probe let
    /// through, or a Negotiate challenge taken (`req.newurl`).
    pub(crate) fn again(&self) -> bool {
        self.reload || self.negotiated
    }

    /// Whether a 401 or 407 is an error to fail on, as other codes of 400
    /// or more are (`http_should_fail`): one asking for credentials the
    /// request has for that peer, not yet refused, is not.
    pub(crate) fn fails(&self, code: u16, asked: &AuthAsked) -> bool {
        match code {
            401 => !asked.host.credentials || self.problem,
            407 => !asked.proxy.credentials || self.problem,
            _ => true,
        }
    }
}

/// The method `challenges` lead a request asking `asked` to pick, in C's
/// order of preference, Bearer only if `bearer`; none if none fits.
fn pick(challenges: &Challenges, asked: &PeerAsked, bearer: bool) -> AuthMethods {
    let mut open = challenges.open(asked) & asked.want;
    if !bearer {
        open = open & !AuthMethods::BEARER;
    }
    // Picked whatever the credentials, empty ones too.
    if open.contains(AuthMethods::NEGOTIATE) {
        AuthMethods::NEGOTIATE
    } else if open.contains(AuthMethods::BEARER) {
        AuthMethods::BEARER
    } else if open.contains(AuthMethods::DIGEST) && asked.user_or_password {
        AuthMethods::DIGEST
    } else if open.contains(AuthMethods::BASIC) && asked.user_or_password {
        AuthMethods::BASIC
    } else {
        AuthMethods::NONE
    }
}

/// Any request's view of authenticating, for the properties of what
/// reads a response.
#[cfg(test)]
pub(crate) mod arbitrary {
    use proptest::prelude::*;

    use super::{AuthAsked, PeerAsked};
    use crate::options::AuthMethods;

    /// Any set of the methods, `ONLY` and `OTHER` among them.
    pub(crate) fn methods() -> impl Strategy<Value = AuthMethods> {
        any::<u8>().prop_map(|bits| {
            [
                AuthMethods::BASIC,
                AuthMethods::DIGEST,
                AuthMethods::BEARER,
                AuthMethods::OTHER,
                AuthMethods::ONLY,
            ]
            .into_iter()
            .enumerate()
            .filter(|&(i, _)| bits & (1 << i) != 0)
            .fold(AuthMethods::NONE, |set, (_, m)| set | m)
        })
    }

    pub(crate) fn peer_asked() -> impl Strategy<Value = PeerAsked> {
        (methods(), methods(), methods(), any::<[bool; 5]>()).prop_map(
            |(want, picked, avail, [credentials, user_or_password, bearer, done, digest_nonce])| {
                PeerAsked {
                    want,
                    picked,
                    credentials,
                    user_or_password: credentials && user_or_password,
                    bearer: credentials && bearer,
                    done,
                    avail,
                    digest_nonce,
                    sspi_digest: false,
                    hashes: crate::tls::Hashes {
                        sha512_256: digest_nonce,
                    },
                }
            },
        )
    }

    /// A request sent without its body to probe for a challenge, which
    /// a response under 300 has made again (`req.authneg`).
    pub(crate) const PROBE: AuthAsked = AuthAsked {
        probe: true,
        get_or_head: false,
        ..AuthAsked::DEFAULT
    };

    /// A request with a user and password for Basic, which a 401
    /// offering it has made again.
    pub(crate) const BASIC: AuthAsked = AuthAsked {
        host: PeerAsked {
            want: AuthMethods::BASIC,
            credentials: true,
            user_or_password: true,
            ..PeerAsked::DEFAULT
        },
        ..AuthAsked::DEFAULT
    };

    pub(crate) fn auth_asked() -> impl Strategy<Value = AuthAsked> {
        (peer_asked(), peer_asked(), any::<[bool; 3]>()).prop_map(
            |(host, proxy, [probe, get_or_head, problem])| AuthAsked {
                host,
                proxy,
                probe,
                get_or_head,
                problem,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::creds::Credentials;
    use crate::conn::Scheme;
    use crate::tls::Hashes;

    fn shared(host: &[u8]) -> Origin {
        curl_alloc::TryArc::try_new(Peer::new(HTTP, host.to_vec(), 80, None)).unwrap()
    }

    const HTTP: Scheme = Scheme::HTTP;

    /// Methods are read at the start of each comma-separated part, whole
    /// words only, in any case; the one used offered again is refused,
    /// and closes what was open.
    #[test]
    fn reads_challenges_as_c() {
        let read = |values: &[&[u8]], picked| {
            let asked = PeerAsked {
                picked,
                ..PeerAsked::DEFAULT
            };
            let mut c = Challenges::default();
            let mut refused = Vec::new();
            for v in values {
                for note in c.read(v, &asked).unwrap().notes() {
                    match note {
                        HeardNote::Problem(m) => refused.push(m),
                        HeardNote::DuplicateDigest | HeardNote::UnusableDigest => {
                            unreachable!("no Digest here")
                        }
                    }
                }
            }
            (c.open.unwrap(), c.offered, refused)
        };
        let none = AuthMethods::NONE;
        let (b, br) = (AuthMethods::BASIC, AuthMethods::BEARER);
        assert_eq!(read(&[b"Basic realm=\"x\""], none), (b, b, vec![]));
        assert_eq!(read(&[b"basic"], none), (b, b, vec![]));
        assert_eq!(read(&[b"Basicx, Bearer"], none), (br, br, vec![]));
        assert_eq!(read(&[b"X a=\"1\",\t Basic"], none), (b, b, vec![]));
        assert_eq!(read(&[b"X a=\"Basic\""], none), (none, none, vec![]));
        assert_eq!(read(&[b"Bearer, Basic"], b), (none, b | br, vec![b]));
        assert_eq!(read(&[b"Basic", b"Bearer"], b), (br, b | br, vec![b]));
    }

    /// A Digest challenge whose algorithm the build lacks is passed over:
    /// not offered, its challenge forgotten, no problem, so that the next
    /// method offered, or a Digest challenge after it, is taken; a build
    /// with the hash reads it (upstream 397689396f).
    #[test]
    fn a_digest_algorithm_the_build_lacks_is_passed_over() {
        let read = |values: &[&[u8]], sha512_256| {
            let asked = PeerAsked {
                hashes: Hashes { sha512_256 },
                ..PeerAsked::DEFAULT
            };
            let mut c = Challenges::default();
            let mut notes = Vec::new();
            for v in values {
                notes.extend(c.read(v, &asked).unwrap().notes());
            }
            (c, notes)
        };
        let (d, b) = (AuthMethods::DIGEST, AuthMethods::BASIC);
        let sha = b"Digest realm=\"r\", nonce=\"1\", algorithm=SHA-512-256";
        let (c, notes) = read(&[sha, b"Basic realm=\"r\""], false);
        assert_eq!(notes, [HeardNote::UnusableDigest]);
        assert_eq!((c.open.unwrap(), c.offered, c.refused), (b, b, false));
        assert!(
            matches!(&c.digest, Some(DigestRead::Own(d)) if !d.has_nonce()),
            "forgotten"
        );
        let (c, notes) = read(&[sha, b"Digest nonce=\"2\", algorithm=MD5"], false);
        assert_eq!(
            notes,
            [HeardNote::UnusableDigest],
            "the second is no duplicate"
        );
        assert_eq!((c.open.unwrap(), c.offered), (d, d));
        assert!(matches!(&c.digest, Some(DigestRead::Own(d)) if d.has_nonce()));
        let (c, notes) = read(&[sha], true);
        assert!(notes.is_empty());
        assert_eq!((c.open.unwrap(), c.offered), (d, d));
    }

    /// A Digest challenge is read whole, the first in a response only;
    /// one without a blank after the name, or a new nonce not called
    /// stale, is a problem. One malformed leaves nothing of itself: C
    /// keeps it, an algorithm it does not know among it (DIVERGENCE.md);
    /// one well formed after a nonce answered is kept, as C keeps it.
    #[test]
    fn reads_digest_challenges_as_c() {
        let read = |values: &[&[u8]], had_nonce| {
            let asked = PeerAsked {
                digest_nonce: had_nonce,
                ..PeerAsked::DEFAULT
            };
            let mut c = Challenges::default();
            let mut notes = Vec::new();
            for v in values {
                notes.extend(c.read(v, &asked).unwrap().notes());
            }
            (c, notes)
        };
        let d = AuthMethods::DIGEST;
        let (c, notes) = read(&[b"Digest realm=\"r\", nonce=\"1\", Basic"], false);
        assert_eq!(
            (c.open.unwrap(), c.offered, c.refused),
            (d | AuthMethods::BASIC, d | AuthMethods::BASIC, false)
        );
        assert!(notes.is_empty() && matches!(&c.digest, Some(DigestRead::Own(d)) if d.has_nonce()));
        let (c, notes) = read(&[b"Digest nonce=\"1\"", b"Digest nonce=\"2\""], false);
        assert_eq!(notes, [HeardNote::DuplicateDigest]);
        assert!(!c.refused);
        // A duplicate adds Digest to what is offered, and leaves the rest.
        let (c, _) = read(
            &[b"Basic", b"Digest nonce=\"1\"", b"Digest nonce=\"2\""],
            false,
        );
        assert_eq!(c.offered, d | AuthMethods::BASIC);
        // So does one read for SSPI, which keeps the challenge as it came.
        let sspi = PeerAsked {
            sspi_digest: true,
            ..PeerAsked::DEFAULT
        };
        let mut c = Challenges::default();
        c.read(b"Basic", &sspi).unwrap();
        c.read(b"Digest nonce=\"1\"", &sspi).unwrap();
        assert_eq!(c.offered, d | AuthMethods::BASIC);
        let (c, notes) = read(&[b"Digest\tnonce=\"1\""], false);
        assert!(notes.is_empty() && !c.refused(), "a tab before the pairs");
        assert!(
            Challenges::default()
                .read(b"Digest nonce=\"1\"", &PeerAsked::DEFAULT)
                .unwrap()
                .is_empty()
        );
        let left_nothing =
            |c: &Challenges| matches!(&c.digest, Some(DigestRead::Own(d)) if !d.has_nonce());
        let unknown = b"Digest nonce=\"1\", algorithm=\"MD5; x=y\"";
        for bad in [
            &b"Digest"[..],
            b"Digest,nonce=1",
            b"Digest realm=\"r\"",
            unknown,
        ] {
            let (c, notes) = read(&[bad], false);
            assert_eq!(
                (c.refused(), notes),
                (true, vec![HeardNote::Problem(d)]),
                "{bad:?}"
            );
            assert!(left_nothing(&c), "{bad:?}");
        }
        let (c, _) = read(&[b"Digest nonce=\"2\""], true);
        assert!(c.refused, "a nonce answered, and a new one not stale");
        assert!(!left_nothing(&c), "kept, for other credentials to answer");
        let (c, _) = read(&[b"Digest nonce=\"2\", stale=true"], true);
        assert!(!c.refused);
        // However many a line has, what it says is bounded.
        let mut many = b"Digest nonce=1".to_vec();
        for _ in 0..20 {
            many.extend_from_slice(b", Digest");
        }
        let (_, notes) = read(&[&many], false);
        assert_eq!(notes.len(), HEARD);
        // Left open by an earlier response not acted on, a Digest
        // challenge is not read again (test 2027).
        let leftover = PeerAsked {
            avail: d,
            ..PeerAsked::DEFAULT
        };
        let mut c = Challenges::default();
        let notes: Vec<_> = c
            .read(b"Digest nonce=\"9\"", &leftover)
            .unwrap()
            .notes()
            .collect();
        assert_eq!(notes, [HeardNote::DuplicateDigest]);
        assert!(c.digest.is_none());
        // A refusal closes it, and the next is read.
        let basic = PeerAsked {
            picked: AuthMethods::BASIC,
            ..leftover
        };
        let mut c = Challenges::default();
        let notes: Vec<_> = c
            .read(b"Basic, Digest nonce=\"9\"", &basic)
            .unwrap()
            .notes()
            .collect();
        assert_eq!(notes, [HeardNote::Problem(AuthMethods::BASIC)]);
        assert!(c.digest.is_some());
    }

    fn offered(m: AuthMethods) -> Challenges {
        Challenges {
            open: Some(m),
            offered: m,
            refused: false,
            digest: None,
            negotiated: false,
            cleared: false,
        }
    }

    /// What a response offering the origin `host` leads to.
    fn host_act(code: u16, host: Challenges, asked: &PeerAsked) -> AuthAct {
        let offered = Offered {
            host,
            proxy: Challenges::default(),
        };
        let asked = AuthAsked {
            host: *asked,
            ..AuthAsked::DEFAULT
        };
        AuthAct::of(code, &offered, &asked)
    }

    fn of_host(asked: &PeerAsked) -> AuthAsked {
        AuthAsked {
            host: *asked,
            ..AuthAsked::DEFAULT
        }
    }

    /// Negotiate is offered by its name as other methods are, never
    /// refused as it is read, and what follows each is handed on whole,
    /// its blanks passed, the rest of the value with it, as C hands it to
    /// `Curl_input_negotiate`.
    #[test]
    fn reads_negotiate_challenges_as_c() {
        let asked = PeerAsked {
            picked: AuthMethods::NEGOTIATE,
            ..PeerAsked::DEFAULT
        };
        let mut c = Challenges::default();
        assert!(c.read(b"Negotiate abc", &asked).unwrap().is_empty());
        assert_eq!(c.open, Some(AuthMethods::NEGOTIATE));
        assert_eq!(c.offered, AuthMethods::NEGOTIATE);
        assert!(!c.refused, "taken where the head is read");
        let all = |v: &'static [u8]| negotiate_challenges(v).collect::<Vec<_>>();
        assert_eq!(all(b"Negotiate"), [b""]);
        assert_eq!(all(b"Negotiate \t RA=="), [b"RA=="]);
        assert_eq!(all(b"Basic, Negotiate RA==, NTLM"), [&b"RA==, NTLM"[..]]);
        assert_eq!(all(b"Negotiate, Negotiate"), [&b", Negotiate"[..], b""]);
        assert!(all(b"Negotiatex, NegotiateY").is_empty());
        assert!(all(b"X a=\"Negotiate\"").is_empty());
        // A challenge answered clears what went wrong before it; one
        // refused after it stands.
        let mut c = Challenges::default();
        c.read(
            b"Basic",
            &PeerAsked {
                picked: AuthMethods::BASIC,
                ..PeerAsked::DEFAULT
            },
        )
        .unwrap();
        assert!(c.refused);
        c.negotiate_answered(true);
        assert!(!c.refused && c.negotiated && c.cleared);
        c.negotiate_answered(false);
        assert!(c.refused && c.negotiated);
    }

    /// Negotiate is picked before any other method offered and wanted,
    /// with credentials empty or not; a challenge taken has the request
    /// made again with or without a pick, even with authenticating gone
    /// wrong before, which it clears.
    #[test]
    fn acts_on_negotiate_as_c() {
        let asked = PeerAsked {
            want: AuthMethods::ANY,
            credentials: true,
            user_or_password: true,
            bearer: true,
            ..PeerAsked::DEFAULT
        };
        let all = || {
            offered(
                AuthMethods::BASIC
                    | AuthMethods::DIGEST
                    | AuthMethods::BEARER
                    | AuthMethods::NEGOTIATE,
            )
        };
        assert_eq!(
            host_act(401, all(), &asked).picked,
            Some(AuthMethods::NEGOTIATE)
        );
        let empty = PeerAsked {
            user_or_password: false,
            bearer: false,
            ..asked
        };
        let negotiate = || offered(AuthMethods::NEGOTIATE);
        assert_eq!(
            host_act(401, negotiate(), &empty).picked,
            Some(AuthMethods::NEGOTIATE)
        );
        let unwanted = PeerAsked {
            want: AuthMethods::BASIC,
            ..asked
        };
        assert!(host_act(401, negotiate(), &unwanted).problem);
        let mut taken = negotiate();
        taken.negotiate_answered(true);
        let none = PeerAsked::DEFAULT;
        let act = host_act(401, taken, &none);
        assert!(act.again() && !act.reload && act.picked.is_none());
        let problem = AuthAsked {
            host: none,
            problem: true,
            ..AuthAsked::DEFAULT
        };
        let mut taken = negotiate();
        taken.negotiate_answered(true);
        let act = AuthAct::of(
            401,
            &Offered {
                host: taken,
                proxy: Challenges::default(),
            },
            &problem,
        );
        assert!(!act.problem && act.again(), "cleared");
        let mut refused = negotiate();
        refused.negotiate_answered(false);
        let act = host_act(401, refused, &none);
        assert!(act.problem && !act.again());
    }

    /// A 401 with credentials picks Basic if offered and wanted, else is
    /// a problem; with none, nothing is picked. Only a 401 the request
    /// can still answer escapes fail-on-error.
    #[test]
    fn acts_on_a_401_as_c() {
        let asked = PeerAsked {
            want: AuthMethods::ANY,
            credentials: true,
            user_or_password: true,
            ..PeerAsked::DEFAULT
        };
        let act = host_act(401, offered(AuthMethods::BASIC), &asked);
        assert_eq!(
            (act.picked, act.reload, act.problem),
            (Some(AuthMethods::BASIC), true, false)
        );
        assert!(!act.fails(401, &of_host(&asked)));
        let act = host_act(401, offered(AuthMethods::BEARER), &asked);
        assert_eq!(
            (act.picked, act.reload, act.problem),
            (Some(AuthMethods::NONE), false, true)
        );
        assert!(act.fails(401, &of_host(&asked)));
        let digest_only = PeerAsked {
            want: AuthMethods::DIGEST,
            ..asked
        };
        let act = host_act(401, offered(AuthMethods::BASIC), &digest_only);
        assert!(act.problem && !act.reload);
        let both = || offered(AuthMethods::BASIC | AuthMethods::BEARER);
        let act = host_act(401, both(), &asked);
        assert_eq!(act.picked, Some(AuthMethods::BASIC), "no token: not Bearer");
        let token = PeerAsked {
            bearer: true,
            ..asked
        };
        let act = host_act(401, both(), &token);
        assert_eq!(act.picked, Some(AuthMethods::BEARER), "Bearer before Basic");
        let empty = PeerAsked {
            user_or_password: false,
            ..asked
        };
        assert!(host_act(401, offered(AuthMethods::BASIC), &empty).problem);
        let without = PeerAsked::DEFAULT;
        let act = host_act(401, offered(AuthMethods::BASIC), &without);
        assert_eq!(act, AuthAct::default());
        assert!(act.fails(401, &of_host(&without)));
        assert!(host_act(200, offered(AuthMethods::BASIC), &asked) == AuthAct::default());
        // Digest after Bearer, before Basic, and only with a user or a
        // password.
        let all = || offered(AuthMethods::BASIC | AuthMethods::DIGEST | AuthMethods::BEARER);
        assert_eq!(
            host_act(401, all(), &asked).picked,
            Some(AuthMethods::DIGEST)
        );
        assert_eq!(
            host_act(401, all(), &token).picked,
            Some(AuthMethods::BEARER)
        );
        assert!(host_act(401, offered(AuthMethods::DIGEST), &empty).problem);
        // A 401 with no challenge picks from what was left open.
        let leftover = PeerAsked {
            avail: AuthMethods::DIGEST,
            ..asked
        };
        let act = host_act(401, Challenges::default(), &leftover);
        assert_eq!(act.picked, Some(AuthMethods::DIGEST));
    }

    /// A 407 picks for the proxy as a 401 does for the origin, never
    /// Bearer; a 401 leaves the proxy alone, and a problem with either
    /// stops both (`state.authproblem`).
    #[test]
    fn acts_on_a_407_as_c() {
        let creds = PeerAsked {
            want: AuthMethods::ANY,
            credentials: true,
            user_or_password: true,
            bearer: true,
            ..PeerAsked::DEFAULT
        };
        let asked = AuthAsked {
            host: creds,
            proxy: creds,
            ..AuthAsked::DEFAULT
        };
        let of = |code, host, proxy| AuthAct::of(code, &Offered { host, proxy }, &asked);
        let both = || offered(AuthMethods::BASIC | AuthMethods::BEARER);
        let act = of(407, Challenges::default(), both());
        assert_eq!(
            (act.picked, act.proxy_picked, act.reload, act.problem),
            (None, Some(AuthMethods::BASIC), true, false)
        );
        assert!(!act.fails(407, &asked));
        let act = of(401, both(), both());
        assert_eq!(
            (act.picked, act.proxy_picked),
            (Some(AuthMethods::BEARER), None)
        );
        let act = of(407, Challenges::default(), offered(AuthMethods::BEARER));
        assert_eq!(
            (act.proxy_picked, act.reload),
            (Some(AuthMethods::NONE), false)
        );
        assert!(act.problem && act.fails(407, &asked));
        let refused = Challenges {
            refused: true,
            ..offered(AuthMethods::BASIC)
        };
        let act = of(401, both(), refused);
        assert_eq!(
            (act.picked, act.problem),
            (None, true),
            "the proxy's stops the host's"
        );
        let without = AuthAsked {
            proxy: PeerAsked::DEFAULT,
            ..asked
        };
        let act = AuthAct::of(407, &Offered::default(), &without);
        assert!(act.fails(407, &without) && !act.fails(407, &asked));
    }

    /// A probe a server lets through unasked is made again with its
    /// body, done, though no method was picked (test 175); one asked to
    /// authenticate picks as a 401 does.
    #[test]
    fn acts_on_a_probe_as_c() {
        let creds = PeerAsked {
            want: AuthMethods::DIGEST,
            credentials: true,
            user_or_password: true,
            ..PeerAsked::DEFAULT
        };
        let probe = AuthAsked {
            host: creds,
            probe: true,
            get_or_head: false,
            ..AuthAsked::DEFAULT
        };
        let of = |host, asked: &AuthAsked| {
            let offered = Offered {
                host,
                proxy: Challenges::default(),
            };
            AuthAct::of(200, &offered, asked)
        };
        let redirect = AuthAct::of(300, &Offered::default(), &probe);
        assert_eq!(
            redirect,
            AuthAct::default(),
            "only a 2xx lets a probe through"
        );
        let act = of(Challenges::default(), &probe);
        assert_eq!(
            (act.picked, act.reload, act.done, act.problem),
            (Some(AuthMethods::NONE), true, true, true)
        );
        let get = AuthAsked {
            get_or_head: true,
            ..probe
        };
        assert!(!of(Challenges::default(), &get).reload);
        let done = AuthAsked {
            host: PeerAsked {
                done: true,
                ..creds
            },
            ..probe
        };
        assert!(!of(Challenges::default(), &done).reload);
        let digest = Challenges {
            open: Some(AuthMethods::DIGEST),
            offered: AuthMethods::DIGEST,
            ..Challenges::default()
        };
        let act = AuthAct::of(
            401,
            &Offered {
                host: digest,
                proxy: Challenges::default(),
            },
            &probe,
        );
        assert_eq!(
            (act.picked, act.reload, act.done),
            (Some(AuthMethods::DIGEST), true, false)
        );
    }

    /// A Digest challenge answers only the origin that sent it, and only
    /// with the credentials it was first answered with; a response not
    /// acted on leaves what it offered open for the next (`avail`).
    #[test]
    fn keeps_digest_for_its_origin_and_credentials() {
        let peer = |host: &[u8]| shared(host);
        let creds = |password: &[u8]| Credentials::of_options(b"u", password, b"");
        let read = |auth: &mut PeerAuth| {
            let digest = Digest::decode(b"realm=\"r\", nonce=\"n\"", Hashes::NONE).unwrap();
            let challenges = Challenges {
                open: Some(AuthMethods::DIGEST),
                offered: AuthMethods::DIGEST,
                refused: false,
                digest: Some(DigestRead::Own(digest)),
                ..Challenges::default()
            };
            auth.apply(None, false, challenges, &peer(b"a"), None)
                .unwrap();
        };
        let answers = |auth: &mut PeerAuth, at: &Origin, c: &Credentials| {
            let request = AuthRequest {
                side: Side::Host,
                origin: at,
                method: b"GET",
                uri: b"/",
                get_or_head: true,
                pick_follows: false,
                trusted: Some(OriginTrusted::testing()),
            };
            let out = auth
                .output(
                    Some(c.secret()),
                    false,
                    &request,
                    |_| Ok(()),
                    &mut DigestSaid::default(),
                )
                .unwrap();
            out.header.is_some()
        };
        let (a, b, right) = (peer(b"A"), peer(b"b"), creds(b"p"));
        let mut auth = PeerAuth::default();
        auth.start(AuthMethods::DIGEST);
        read(&mut auth);
        assert_eq!(
            auth.asked(None, &a, false, Hashes::NONE).avail,
            AuthMethods::DIGEST
        );
        assert!(auth.asked(None, &a, false, Hashes::NONE).digest_nonce);
        assert!(!auth.asked(None, &b, false, Hashes::NONE).digest_nonce);
        assert!(
            answers(&mut auth, &a, &right),
            "its own origin, in any case"
        );
        assert!(answers(&mut auth, &a, &right), "and again");
        assert!(!answers(&mut auth, &a, &creds(b"q")), "other credentials");
        assert!(!answers(&mut auth, &a, &right), "start it over");
        read(&mut auth);
        assert!(!answers(&mut auth, &b, &right), "another origin");
        assert!(!answers(&mut auth, &a, &right), "starts it over too");
        // Two differences in the bytes do not cancel out.
        read(&mut auth);
        assert!(answers(&mut auth, &a, &creds(b"ab")));
        assert!(!answers(&mut auth, &a, &creds(b"ba")), "other credentials");
        // A challenge refused for want of a nonce leaves nothing, and
        // answers nothing.
        let refused = Digest::decode(b"realm=\"r\"", Hashes::NONE);
        assert_eq!(refused.err(), Some(DigestError::Bad));
        let challenges = Challenges {
            open: Some(AuthMethods::DIGEST),
            offered: AuthMethods::DIGEST,
            refused: true,
            digest: Some(DigestRead::Own(Digest::default())),
            ..Challenges::default()
        };
        auth.apply(None, false, challenges, &a, None).unwrap();
        assert!(!auth.asked(None, &a, false, Hashes::NONE).digest_nonce);
        assert!(!answers(&mut auth, &a, &right), "no nonce to answer");
        // A pick leaves nothing open.
        let a_again = peer(b"a");
        auth.apply(
            Some(AuthMethods::DIGEST),
            false,
            Challenges::default(),
            &a_again,
            None,
        )
        .unwrap();
        assert_eq!(
            auth.asked(None, &a, false, Hashes::NONE).avail,
            AuthMethods::NONE
        );
    }

    /// Digest's state says why it starts over as a request asks for it
    /// (`digest_flush_stale`): kept for no peer yet, a challenge or not,
    /// or for another; answered with other credentials. A challenge read
    /// keeps its peer and forgets the credentials, as C's
    /// `Curl_input_digest` does.
    #[test]
    fn digest_says_why_it_starts_over() {
        let peer = |host: &[u8]| shared(host);
        let creds = |password: &[u8]| Credentials::of_options(b"u", password, b"");
        let (a, b) = (peer(b"a"), peer(b"b"));
        let restarted = |auth: &mut PeerAuth, at: &Origin, c: &Credentials| {
            let request = AuthRequest {
                side: Side::Host,
                origin: at,
                method: b"GET",
                uri: b"/",
                get_or_head: true,
                pick_follows: false,
                trusted: Some(OriginTrusted::testing()),
            };
            let mut said = DigestSaid::default();
            auth.output(Some(c.secret()), false, &request, |_| Ok(()), &mut said)
                .unwrap();
            said.restarted()
        };
        let mut auth = PeerAuth::default();
        auth.start(AuthMethods::DIGEST);
        let (p, q) = (creds(b"p"), creds(b"q"));
        assert_eq!(restarted(&mut auth, &a, &p), Some(Restarted::Peer), "first");
        assert_eq!(restarted(&mut auth, &a, &p), None, "no challenge yet");
        let digest = Digest::decode(b"realm=\"r\", nonce=\"n\"", Hashes::NONE).unwrap();
        let challenges = Challenges {
            open: Some(AuthMethods::DIGEST),
            offered: AuthMethods::DIGEST,
            refused: false,
            digest: Some(DigestRead::Own(digest)),
            ..Challenges::default()
        };
        auth.apply(None, false, challenges, &a, None).unwrap();
        assert_eq!(restarted(&mut auth, &a, &q), None, "read, then answered");
        assert_eq!(restarted(&mut auth, &a, &p), Some(Restarted::Credentials));
        assert_eq!(restarted(&mut auth, &a, &p), None);
        assert_eq!(restarted(&mut auth, &b, &p), Some(Restarted::Peer));
        assert_eq!(restarted(&mut auth, &a, &p), Some(Restarted::Peer));
    }

    /// The handle's state as transfers read it: a problem acted on, until
    /// the next transfer; the proxy's methods left open; a side finished,
    /// or done by a response.
    #[test]
    fn keeps_the_handle_s_state() {
        let peer = Peer::new(HTTP, b"h".to_vec(), 80, None);
        let mut auth = Auth::default();
        auth.start(
            AuthMethods::ANY,
            AuthMethods::ANY,
            ProxyGeneration::default(),
        );
        assert!(!auth.problem());
        let problem = AuthAct {
            problem: true,
            ..AuthAct::default()
        };
        auth.apply(&problem, Offered::default(), &peer, &peer, None)
            .unwrap();
        assert!(auth.problem());
        auth.start(
            AuthMethods::ANY,
            AuthMethods::ANY,
            ProxyGeneration::default(),
        );
        assert!(!auth.problem(), "until the next transfer");
        assert!(!auth.proxy_offers(&Challenges::default()));
        assert!(auth.proxy_offers(&offered(AuthMethods::BASIC)));
        let open = Offered {
            host: Challenges::default(),
            proxy: offered(AuthMethods::BASIC),
        };
        auth.apply(&AuthAct::default(), open, &peer, &peer, None)
            .unwrap();
        assert!(auth.proxy_offers(&Challenges::default()), "left open");
        assert!(
            !auth.proxy_offers(&offered(AuthMethods::NONE)),
            "a refusal closes them"
        );
        let asked = |auth: &Auth| {
            auth.asked(
                (None, &peer),
                (None, &peer),
                false,
                true,
                false,
                Hashes::NONE,
            )
        };
        assert!(!asked(&auth).host.done && !asked(&auth).proxy.done);
        auth.side(Side::Proxy).finish();
        assert!(asked(&auth).proxy.done && !asked(&auth).host.done);
        let done = AuthAct {
            done: true,
            ..AuthAct::default()
        };
        auth.apply(&done, Offered::default(), &peer, &peer, None)
            .unwrap();
        assert!(asked(&auth).host.done);
    }

    /// The method picked for one peer is not used with another, nor what
    /// the one offered picked from, unless it follows the transfer there
    /// (`auth_tie_to_peer`, tests 1753 to 1755).
    #[test]
    fn the_method_picked_is_its_peer_s() {
        let (a, b) = (shared(b"a"), shared(b"b"));
        let basic = AuthMethods::BASIC;
        let sends = |auth: &mut PeerAuth, at: &Origin, pick_follows| {
            let request = AuthRequest {
                side: Side::Host,
                origin: at,
                pick_follows,
                method: b"GET",
                uri: b"/",
                get_or_head: true,
                trusted: Some(OriginTrusted::testing()),
            };
            let secret = Some(Secret::new(b"u", b"p", b""));
            let mut said = DigestSaid::default();
            let out = auth.output(secret, false, &request, |_| Ok(()), &mut said);
            out.unwrap().header.is_some()
        };
        let picked = || {
            let mut auth = PeerAuth::default();
            auth.start(AuthMethods::ANY);
            assert!(!sends(&mut auth, &a, false), "it is asked first");
            auth.apply(Some(basic), false, offered(basic), &a, None)
                .unwrap();
            assert!(sends(&mut auth, &a, false));
            auth
        };
        let mut auth = picked();
        assert!(!sends(&mut auth, &b, false), "another is asked first");
        assert!(!sends(&mut auth, &a, false), "and it anew");
        let mut auth = picked();
        assert!(sends(&mut auth, &b, true), "it follows");
        assert!(sends(&mut auth, &b, false), "and is the other's then");
        assert!(!sends(&mut auth, &a, false));
        let mut auth = picked();
        auth.avail = basic;
        auth.tie(&a, false);
        assert_eq!(auth.avail, basic);
        auth.tie(&b, false);
        assert_eq!(auth.avail, AuthMethods::NONE);
    }

    /// Basic and Digest only with a user or a password, Bearer only with
    /// a token; a token sent only where the application sends no
    /// Authorization of its own.
    #[test]
    fn picks_and_sends_by_what_the_credentials_have() {
        let peer = shared(b"h");
        let (none, b, br) = (AuthMethods::NONE, AuthMethods::BASIC, AuthMethods::BEARER);
        let pick = |secret: Secret<'_>, methods| {
            let mut auth = Auth::default();
            auth.start(
                AuthMethods::ANY,
                AuthMethods::NONE,
                ProxyGeneration::default(),
            );
            let asked = auth.asked(
                (Some(secret), &peer),
                (None, &peer),
                false,
                true,
                false,
                Hashes::NONE,
            );
            let offered = Offered {
                host: offered(methods),
                proxy: Challenges::default(),
            };
            AuthAct::of(401, &offered, &asked).picked
        };
        assert_eq!(pick(Secret::new(b"", b"", b""), b), Some(none));
        assert_eq!(pick(Secret::new(b"u", b"", b""), b), Some(b));
        assert_eq!(pick(Secret::new(b"", b"p", b""), b), Some(b));
        assert_eq!(pick(Secret::new(b"u", b"p", b""), b | br), Some(b));
        let token = |bearer: &[u8]| Credentials::of_options(b"u", b"", bearer);
        assert_eq!(pick(token(b"t").secret(), b | br), Some(br));
        let request = AuthRequest {
            side: Side::Host,
            origin: &peer,
            method: b"GET",
            uri: b"/",
            get_or_head: true,
            pick_follows: false,
            trusted: Some(OriginTrusted::testing()),
        };
        let send = |c: &Credentials, custom| {
            let mut side = PeerAuth::default();
            side.start(br);
            side.output(
                Some(c.secret()),
                custom,
                &request,
                |_| Ok(()),
                &mut DigestSaid::default(),
            )
            .unwrap()
            .header
        };
        assert_eq!(send(&token(b"t"), false), Some((br, b"t".to_vec())));
        assert_eq!(send(&token(b"t"), true), None, "the application's own");
        assert_eq!(send(&token(b""), false), None, "no token");
    }

    /// AWS SigV4 wanted alone is in use at once, sending nothing itself:
    /// the request is signed where it is made. A proxy never uses it.
    #[test]
    fn aws_sigv4_is_used_at_once_and_never_by_a_proxy() {
        let peer = shared(b"h");
        let request = AuthRequest {
            side: Side::Host,
            origin: &peer,
            method: b"GET",
            uri: b"/",
            get_or_head: true,
            pick_follows: false,
            trusted: Some(OriginTrusted::testing()),
        };
        let sigv4 = AuthMethods::AWS_SIGV4;
        let mut auth = Auth::default();
        auth.start(sigv4, sigv4, ProxyGeneration::default());
        let secret = || Some(Secret::new(b"u", b"p", b""));
        let mut output = |side| {
            let out = auth
                .side(side)
                .output(
                    secret(),
                    false,
                    &request,
                    |_| Ok(()),
                    &mut DigestSaid::default(),
                )
                .unwrap();
            (out.used, out.header, out.probe)
        };
        assert_eq!(output(Side::Host), (sigv4, None, false));
        assert_eq!(output(Side::Proxy), (AuthMethods::NONE, None, false));
    }

    /// A message signature wanted alone is in use at once, with
    /// credentials or without, sending nothing itself: the request is
    /// signed where it is made. Not to an origin the application's
    /// settings may not go to, and never to a proxy.
    #[test]
    fn a_message_signature_is_used_at_once_and_never_by_a_proxy() {
        let peer = shared(b"h");
        let sig = AuthMethods::HTTPSIG;
        for (secret, trusted, used) in [
            (None, true, sig),
            (Some(Secret::new(b"u", b"p", b"")), true, sig),
            (None, false, AuthMethods::NONE),
        ] {
            let request = AuthRequest {
                side: Side::Host,
                origin: &peer,
                method: b"GET",
                uri: b"/",
                get_or_head: true,
                pick_follows: false,
                trusted: trusted.then(OriginTrusted::testing),
            };
            let mut auth = Auth::default();
            auth.start(sig, sig, ProxyGeneration::default());
            let mut output = |side| {
                let out = auth
                    .side(side)
                    .output(
                        secret,
                        false,
                        &request,
                        |_| Ok(()),
                        &mut DigestSaid::default(),
                    )
                    .unwrap();
                (out.used, out.header, out.probe)
            };
            assert_eq!(output(Side::Host), (used, None, false), "{trusted}");
            assert_eq!(output(Side::Proxy), (AuthMethods::NONE, None, false));
            assert!(auth.side(Side::Host).done);
        }
    }

    /// The values the C tool sends, and RFC 4648's vectors.
    #[test]
    fn encodes_basic_as_c() {
        let basic = |u: &[u8], p: &[u8]| {
            let secret = Secret::new(u, p, b"");
            secret
                .basic()
                .unwrap()
                .map(|b| String::from_utf8(b).unwrap())
        };
        assert_eq!(basic(b"", b"example").as_deref(), Some("OmV4YW1wbGU="));
        assert_eq!(basic(b"u", b"").as_deref(), Some("dTo="));
        assert_eq!(basic(b"a\x01b", b"x").as_deref(), Some("YQFiOng="));
        assert_eq!(basic(b"fo", b"").as_deref(), Some("Zm86"));
        assert_eq!(basic(b"foob", b"r").as_deref(), Some("Zm9vYjpy"));
        // `http://@host/` and `http://:@host/` send none.
        assert_eq!(basic(b"", b""), None);
    }

    /// Words of challenges, and challenges whole.
    const CHALLENGE_WORDS: &[&[u8]] = &[
        b"Basic",
        b"Digest",
        b"Bearer",
        b"NTLM",
        b" ",
        b"\t",
        b",",
        b", ",
        b"=",
        b"\"",
        b"realm=\"r\"",
        b"nonce=\"n\"",
        b"qop=\"auth\"",
        b"qop=auth-int",
        b"stale=true",
        b"algorithm=MD5",
        b"algorithm=SHA-256-SESS",
        b"opaque=\"o\"",
        b"\\",
        b"\r\n",
    ];
    const CHALLENGES: &[&[u8]] = &[
        b"Basic realm=\"x\"",
        b"Digest realm=\"r\", nonce=\"1\", qop=\"auth,auth-int\", algorithm=MD5-sess, \
          opaque=\"o\", Basic",
        b"Bearer, Basic realm=\"x\", Digest nonce=\"2\", stale=true",
        b"Digest nonce=\"a\\\"b\", userhash=true, algorithm=SHA-512-256",
    ];

    proptest::proptest! {
        #![proptest_config(crate::untrusted::config(256))]

        /// Any challenges, read one line after another into what a
        /// response offered, then acted on for any request: no panic,
        /// and only the methods there are offered.
        #[test]
        fn any_challenges_are_read(
            values in proptest::collection::vec(
                crate::untrusted::input(CHALLENGE_WORDS, CHALLENGES, 12), 1..4),
            asked in arbitrary::auth_asked(),
            code in proptest::prop_oneof![
                proptest::strategy::Just(401u16),
                proptest::strategy::Just(407),
                100..600u16,
            ],
        ) {
            let mut offered = Offered::default();
            for v in &values {
                let sides = [
                    (&mut offered.host, &asked.host),
                    (&mut offered.proxy, &asked.proxy),
                ];
                for (challenges, side) in sides {
                    let heard = challenges.read(v, side).expect("no allocation fails");
                    proptest::prop_assert!(heard.notes().count() <= HEARD);
                }
            }
            let known = AuthMethods::BASIC | AuthMethods::DIGEST | AuthMethods::BEARER;
            for c in [&offered.host, &offered.proxy] {
                proptest::prop_assert_eq!(c.offered & !known, AuthMethods::NONE);
            }
            let act = AuthAct::of(code, &offered, &asked);
            act.fails(code, &asked);
        }
    }
}
