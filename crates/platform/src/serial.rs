//! Serial ports, for a BACnet MS/TP bus through a USB to RS-485 adapter. [`Listener`] has no way
//! to write, so a listener can never disturb the bus; [`Port`] also writes, for a tool that has
//! been asked to send.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

/// Serial ports this computer has now (COM ports on Windows, /dev/tty* on Unix).
pub fn ports() -> io::Result<Vec<PathBuf>> {
    serial2::SerialPort::available_ports()
}

/// A port opened for reading only, at 8 data bits, no parity, 1 stop bit, no flow control.
pub struct Listener {
    port: serial2::SerialPort,
}

/// A port that reads and writes, set up like [`Listener`].
pub struct Port {
    listener: Listener,
}

impl Port {
    pub fn open(name: &str, baud: u32, wait: Duration) -> io::Result<Self> {
        Ok(Self { listener: Listener::open(name, baud, wait)? })
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.listener.read(buf)
    }

    /// Sends all of `bytes` in one write, so frames sent together leave back to back.
    pub fn write_all(&self, bytes: &[u8]) -> io::Result<()> {
        self.listener.port.write_all(bytes)
    }
}

impl Listener {
    /// Opens `name` (for example `COM5` or `/dev/ttyUSB0`) at `baud`. Each read waits at most
    /// `wait` for bytes.
    pub fn open(name: &str, baud: u32, wait: Duration) -> io::Result<Self> {
        let mut port = serial2::SerialPort::open(name, |mut s: serial2::Settings| {
            s.set_raw();
            s.set_baud_rate(baud)?;
            s.set_char_size(serial2::CharSize::Bits8);
            s.set_stop_bits(serial2::StopBits::One);
            s.set_parity(serial2::Parity::None);
            s.set_flow_control(serial2::FlowControl::None);
            Ok(s)
        })?;
        port.set_read_timeout(wait)?;
        Ok(Self { port })
    }

    /// Reads what has arrived; `Ok(0)` when nothing came within the wait.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.port.read(buf) {
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => Ok(0),
            other => other,
        }
    }
}
