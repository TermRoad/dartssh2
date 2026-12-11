// Also uses test_utils.dart, which imports dart:io.
@TestOn('vm')
@Tags(['integration'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/utils/hostkey_fingerprint.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

/// User certificates and host key blobs against the OpenSSH server started by
/// tool/start_test_sshd.sh, which trusts test/fixtures/ssh-cert/user_ca.pub.
void main() {
  Future<SSHClient> connect(List<SSHIdentity> identities) async => SSHClient(
        await SSHSocket.connect(localSshdHost, localSshdPort),
        username: localSshdUser,
        identities: identities,
      );

  group('user certificates', () {
    for (final name in ['id_ed25519', 'id_ecdsa', 'id_rsa']) {
      test('$name signs in through its certificate', () async {
        final key = SSHKeyPair.fromPem(fixture('ssh-cert/$name')).single;
        final client = await connect([
          SSHCertificateIdentity.fromText(
            key,
            fixture('ssh-cert/$name-cert.pub'),
          ),
        ]);
        expect(utf8.decode(await client.run('whoami')).trim(), localSshdUser);
        client.close();
      });

      test('$name alone is refused (the server trusts only the CA)', () async {
        final key = SSHKeyPair.fromPem(fixture('ssh-cert/$name')).single;
        final client = await connect([key]);
        await expectLater(client.authenticated, throwsA(isA<SSHAuthError>()));
        client.close();
      });
    }
  });

  group('onVerifyHostKeyBlob', () {
    test('is given the host key the server presented', () async {
      String? type;
      Uint8List? fingerprint;
      Uint8List? blob;
      final client = SSHClient(
        await SSHSocket.connect(localSshdHost, localSshdPort),
        username: localSshdUser,
        onPasswordRequest: () => localSshdPassword,
        algorithms: const SSHAlgorithms(hostkey: [SSHHostkeyType.ed25519]),
        onVerifyHostKeyBlob: (t, f, b) {
          type = t;
          fingerprint = f;
          blob = b;
          return true;
        },
      );
      await client.authenticated;
      client.close();

      expect(type, 'ssh-ed25519');
      expect(SSHHostKey.getType(blob!), 'ssh-ed25519');
      expect(fingerprint, hostkeyFingerprint(blob!));
      // The same key the server holds, as `ssh-keyscan` reports it.
      final served = await _serverHostKey('ssh_host_ed25519_key.pub');
      if (served != null) expect(base64.encode(blob!), served);
    });

    test('returning false aborts the connection', () async {
      final client = SSHClient(
        await SSHSocket.connect(localSshdHost, localSshdPort),
        username: localSshdUser,
        onPasswordRequest: () => localSshdPassword,
        onVerifyHostKeyBlob: (_, __, ___) => false,
      );
      await expectLater(
        client.authenticated,
        throwsA(
          isA<SSHAuthAbortError>()
              .having((e) => e.reason, 'reason', isA<SSHHostkeyError>()),
        ),
      );
      client.close();
    });
  });
}

/// The base64 blob of the server's host key [file], read from the container
/// tool/start_test_sshd.sh starts, or null when Docker can't be asked.
Future<String?> _serverHostKey(String file) async {
  final name =
      Platform.environment['SSHD_CONTAINER_NAME'] ?? 'dartssh2-test-sshd';
  try {
    final result =
        await Process.run('docker', ['exec', name, 'cat', '/etc/ssh/$file']);
    if (result.exitCode != 0) return null;
    return (result.stdout as String).trim().split(' ')[1];
  } on ProcessException {
    return null;
  }
}
