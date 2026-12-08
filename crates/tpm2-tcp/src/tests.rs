//! Tests that need no simulator binary. The tests that run one are in
//! `tpm2-client`.

use super::*;

/// Reads `N` bytes that a client sent.
fn read_bytes<const N: usize>(stream: &mut TcpStream) -> [u8; N] {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes).unwrap();
    bytes
}

#[test]
fn connection_speaks_the_simulator_protocol() {
    let tpm = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let platform = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut connection =
        TcpConnection::connect(tpm.local_addr().unwrap(), platform.local_addr().unwrap()).unwrap();

    // Plays the simulator's side of each request made below.
    let simulator = thread::spawn(move || {
        let (mut tpm, _) = tpm.accept().unwrap();
        let (mut platform, _) = platform.accept().unwrap();

        // Remote handshake: command code and client version in; server
        // version, endpoint information and terminator out.
        assert_eq!(read_bytes(&mut tpm), [0, 0, 0, 15, 0, 0, 0, 1]);
        tpm.write_all(&[0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 0])
            .unwrap();

        // Power on: signal in, terminator out.
        assert_eq!(read_bytes(&mut platform), [0, 0, 0, 1]);
        platform.write_all(&[0; 4]).unwrap();

        // Send command: command code, locality, length and command in; length,
        // response and terminator out.
        assert_eq!(read_bytes(&mut tpm), [0, 0, 0, 8, 2, 0, 0, 0, 3, 1, 2, 3]);
        tpm.write_all(&[0, 0, 0, 3, 4, 5, 6, 0, 0, 0, 0]).unwrap();

        // Stop: command code in on each port, then the client hangs up.
        for mut stream in [platform, tpm] {
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, [0, 0, 0, 21]);
        }
    });

    let handshake = connection.remote_handshake(1).unwrap();
    assert_eq!(handshake.server_version(), 1);
    assert_eq!(handshake.endpoint_info(), 7);

    connection
        .platform_signal(SimulatorPlatformSignal::PowerOn)
        .unwrap();

    let mut response = [0; 8];
    let response = connection
        .transact(Locality::TWO, &[1, 2, 3], &mut response)
        .unwrap();
    assert_eq!(response, [4, 5, 6]);

    connection.stop_simulator().unwrap();
    simulator.join().unwrap();
}

#[test]
fn transact_recovers_from_a_small_response_buffer() {
    let tpm = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let platform = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut connection =
        TcpConnection::connect(tpm.local_addr().unwrap(), platform.local_addr().unwrap()).unwrap();

    // Answers two 1-byte commands with 3-byte responses.
    let simulator = thread::spawn(move || {
        let (mut tpm, _) = tpm.accept().unwrap();
        for response in [[4, 5, 6], [7, 8, 9]] {
            let _command: [u8; 10] = read_bytes(&mut tpm);
            tpm.write_all(&[0, 0, 0, 3]).unwrap();
            tpm.write_all(&response).unwrap();
            tpm.write_all(&[0; 4]).unwrap();
        }
    });

    let mut too_small = [0; 2];
    let err = connection
        .transact(Locality::ZERO, &[1], &mut too_small)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");

    // The connection is still in step with the simulator.
    let mut response = [0; 3];
    let response = connection
        .transact(Locality::ZERO, &[1], &mut response)
        .unwrap();
    assert_eq!(response, [7, 8, 9]);

    simulator.join().unwrap();
}

#[test]
fn launch_needs_an_absolute_path() {
    let err = TcpSimulator::launch_in(Path::new("simulator"), Path::new("unused")).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
    assert!(!Path::new("unused").exists());
}

#[cfg(feature = "tempfile")]
#[test]
fn launch_fails_when_the_program_exits() {
    // This test program is not a simulator. Given a port number, it runs the
    // tests with that number in their name (there are none), and exits.
    let not_a_simulator = std::env::current_exe().unwrap();
    let err = TcpSimulator::launch(&not_a_simulator).unwrap_err();
    assert!(err.to_string().contains("exited during startup"), "{err}");
}
