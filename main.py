import asyncio
import uvicorn
from console_service import console_app
from proxy_service import proxy_app
import argparse
import sys

async def run_server(app, host, port, name):
    config = uvicorn.Config(app, host=host, port=port, log_level="info")
    server = uvicorn.Server(config)
    try:
        await server.serve()
    except PermissionError:
        print(f"\n[ERROR] Permission denied to bind to port {port}.")
        if port < 1024:
            print(f"To run {name} on port {port}, you usually need root privileges (e.g., use 'sudo').")
            print("Alternatively, pass --proxy-port 8443 to run on a non-privileged port.")
        sys.exit(1)
    except Exception as e:
        print(f"Error starting {name}: {e}")
        sys.exit(1)

async def main():
    parser = argparse.ArgumentParser(description="AI Agent Identity Gateway")
    parser.add_argument("--proxy-port", type=int, default=8443, help="Port for the proxy service (default: 8443 as per plan)")
    parser.add_argument("--console-port", type=int, default=8000, help="Port for the console service (default: 8000)")
    args = parser.parse_args()
    
    from database import engine, Base
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        
    print(f"Starting Proxy Service on port {args.proxy_port}")
    print(f"Starting Web Console on port {args.console_port}")

    proxy_task = asyncio.create_task(run_server(proxy_app, "0.0.0.0", args.proxy_port, "Proxy Server"))
    console_task = asyncio.create_task(run_server(console_app, "0.0.0.0", args.console_port, "Console Server"))
    
    await asyncio.gather(proxy_task, console_task)

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nServers stopped.")
