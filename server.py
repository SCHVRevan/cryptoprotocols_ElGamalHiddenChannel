import socket
import json
from crypto import ElGamalHiddenChannel


def run_server():
    host = '127.0.0.1'
    port = 8888

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((host, port))
    server.listen(1)

    print(f"Server listening on {host}:{port}")

    conn, addr = server.accept()
    print(f"\nNew connection on {addr}")

    try:
        # Get and pars parameters
        data = conn.recv(65536).decode()
        params = json.loads(data)

        p = params['p']
        g = params['g']
        r = params['r']
        m_prime = params['m_prime']
        x = params['X']
        y = params['Y']

        print(f"\nParams received:")
        print(f"p = {p}")
        print(f"g = {g}")
        print(f"r = {r}")
        print(f"M'= {m_prime}")
        print(f"X = {x}")
        print(f"Y = {y}")

        crypto = ElGamalHiddenChannel(p, g, r)

        # Get secret message
        try:
            m = crypto.extract_message(m_prime, x, y)

            response = {
                'status': 'success',
                'extracted_M': m,
                'message': 'The message has been extracted'
            }

            print(f"\nThe secret message has been extracted: M = {m}")

        except Exception as e:
            response = {
                'status': 'error',
                'message': str(e)
            }
            print(f"\nError: {e}")

        conn.send(json.dumps(response).encode())

    finally:
        conn.close()
        server.close()


if __name__ == "__main__":
    run_server()