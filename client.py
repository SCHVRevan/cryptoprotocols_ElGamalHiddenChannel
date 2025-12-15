import socket
import json
from crypto import ElGamalHiddenChannel


def run_client():
    host = '127.0.0.1'
    port = 8888

    print("Client has been started")

    crypto = ElGamalHiddenChannel()

    # Generate correct messages
    m_prime, m = crypto.generate_suitable_messages()

    # Signing
    x, y = crypto.create_signature(m_prime, m)

    # Check if our sign is correct (for third party)
    print(f"\nThird party check:")
    valid = crypto.verify_signature(m_prime, x, y)

    if not valid:
        print("Sign is straight up invalid!")
        return

    data = {
        'p': crypto.p,
        'g': crypto.g,
        'r': crypto.r,
        'm_prime': m_prime,
        'X': x,
        'Y': y
    }

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect((host, port))

    client.send(json.dumps(data).encode())
    print(f"\nSent parameters and data")

    response = client.recv(65536).decode()
    result = json.loads(response)

    print(f"\nResponse received:")
    print(f"Status: {result['status']}")

    if result['status'] == 'success':
        extracted = result['extracted_M']
        print(f"Extracted M: {extracted}")
        print(f"Initial M:   {m}")
        print(f"Matching: {'true' if extracted == m else 'false'}")
    else:
        print(f"Error: {result['message']}")

    client.close()


if __name__ == "__main__":
    run_client()