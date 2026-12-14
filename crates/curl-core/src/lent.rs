//! A value lent out of its home while code that can reach the home runs.

/// A value at home, or out for the length of a [`Lent::with`]. What reads
/// the home meanwhile finds nothing, never a stand-in that passes for the
/// value: it reads through [`Lent::get`] and [`Lent::get_mut`], which say
/// `None`, and a caller at the library's boundary answers that with C's
/// error for the call. It has no `Default`, so a home cannot be emptied
/// with `mem::take`; it is taken only by [`Lent::with`], which puts it
/// back; its state is private, so nothing else can take it out.
#[derive(Debug)]
pub(crate) struct Lent<T>(State<T>);

#[derive(Debug)]
enum State<T> {
    Home(T),
    /// Lent to a [`Lent::with`] under way.
    Out,
}

impl<T> Lent<T> {
    pub(crate) const fn new(value: T) -> Lent<T> {
        Lent(State::Home(value))
    }

    /// A home whose value is out, as a test finds one while another use
    /// has it.
    #[cfg(test)]
    pub(crate) const fn out() -> Lent<T> {
        Lent(State::Out)
    }

    /// The value, if it is home.
    pub(crate) fn get(&self) -> Option<&T> {
        match &self.0 {
            State::Home(value) => Some(value),
            State::Out => None,
        }
    }

    /// The value, if it is home.
    pub(crate) fn get_mut(&mut self) -> Option<&mut T> {
        match &mut self.0 {
            State::Home(value) => Some(value),
            State::Out => None,
        }
    }

    /// Whether it is lent to a [`Lent::with`] under way.
    pub(crate) fn is_out(&self) -> bool {
        matches!(self.0, State::Out)
    }

    /// Run `f` with the value `home` finds in `owner`, out of its home
    /// meanwhile, and with `owner` beside it, to reach whatever else it
    /// holds; the value goes back to where `home` finds it as `f` ends,
    /// on every path, a panic that unwinds included. `None`, and `f` not
    /// run, if the value is out already: a use inside its own use.
    pub(crate) fn with<O: ?Sized, R>(
        owner: &mut O,
        home: impl Fn(&mut O) -> &mut Lent<T>,
        f: impl FnOnce(&mut O, &mut T) -> R,
    ) -> Option<R> {
        let value = match std::mem::replace(&mut home(owner).0, State::Out) {
            State::Home(value) => value,
            State::Out => return None,
        };
        let mut out = Out {
            owner,
            home,
            value: Some(value),
        };
        let Out { owner, value, .. } = &mut out;
        let value = value.as_mut().expect("held until the use ends");
        Some(f(owner, value))
    }
}

/// A value out of its home, and the way back to it: dropped, it puts the
/// value back, whether its use returned or unwound.
struct Out<'o, O: ?Sized, T, P: Fn(&mut O) -> &mut Lent<T>> {
    owner: &'o mut O,
    home: P,
    value: Option<T>,
}

impl<O: ?Sized, T, P: Fn(&mut O) -> &mut Lent<T>> Drop for Out<'_, O, T, P> {
    fn drop(&mut self) {
        let value = self.value.take().expect("put back once");
        let slot = (self.home)(self.owner);
        if slot.is_out() {
            slot.0 = State::Home(value);
        } else if !std::thread::panicking() {
            panic!("a value lent is put back where it was taken out");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Lent;

    struct Owner {
        lent: Lent<Vec<u8>>,
        other: u32,
    }

    fn owner() -> Owner {
        Owner {
            lent: Lent::new(b"held".to_vec()),
            other: 0,
        }
    }

    #[test]
    fn a_value_out_reads_as_absent_and_comes_back() {
        let mut o = owner();
        let r = Lent::with(
            &mut o,
            |o| &mut o.lent,
            |o, v| {
                // The owner is reachable meanwhile; its home is empty.
                o.other += 1;
                assert!(o.lent.is_out());
                assert!(o.lent.get().is_none() && o.lent.get_mut().is_none());
                v.push(b'!');
                v.len()
            },
        );
        assert_eq!(r, Some(5));
        assert_eq!(o.other, 1);
        assert_eq!(o.lent.get().map(Vec::as_slice), Some(&b"held!"[..]));
    }

    #[test]
    fn a_use_inside_its_own_use_finds_nothing_to_take() {
        let mut o = owner();
        let inner = Lent::with(
            &mut o,
            |o| &mut o.lent,
            |o, _| Lent::with(o, |o| &mut o.lent, |_, v| v.len()),
        );
        assert_eq!(inner, Some(None));
        assert!(o.lent.get().is_some(), "the outer use put it back");
    }

    #[test]
    fn a_value_out_goes_back_when_its_use_fails() {
        let mut o = owner();
        let r: Option<Result<(), u8>> = Lent::with(&mut o, |o| &mut o.lent, |_, _| Err(1));
        assert_eq!(r, Some(Err(1)));
        assert!(o.lent.get().is_some());
    }

    #[test]
    fn a_value_out_goes_back_when_its_use_unwinds() {
        let mut o = owner();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Lent::with(
                &mut o,
                |o| &mut o.lent,
                |_, v| {
                    v.push(b'?');
                    panic!("the use fails");
                },
            )
        }));
        assert!(unwound.is_err());
        assert_eq!(o.lent.get().map(Vec::as_slice), Some(&b"held?"[..]));
    }

    #[test]
    fn a_value_put_back_over_another_is_refused() {
        let mut o = owner();
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Lent::with(
                &mut o,
                |o| &mut o.lent,
                |o, _| o.lent = Lent::new(b"stand-in".to_vec()),
            )
        }));
        assert!(refused.is_err());
    }
}
