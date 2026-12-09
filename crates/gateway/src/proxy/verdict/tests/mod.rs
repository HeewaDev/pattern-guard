use super::{Action, Layer, Signal};

mod fusion;
mod unsure;
mod watched;

fn sig(action: Action, layer: Layer) -> Signal {
    Signal::new(action, layer, layer.as_str())
}
