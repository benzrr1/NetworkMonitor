import psutil
import time
from datetime import datetime, timezone
import json


def format_address(address):
    if address:
       return f"{address.ip}:{address.port}"
    else:
       return "Not found" 

def get_process_name(pid):
     if pid is None:
        return "Unknown"
     
     try:
         process = psutil.Process(pid)
         return process.name()
     except (psutil.NoSuchProcess, psutil.AccessDenied):
         return "Unknown"

def check_ioc(address,watchlist):
    if address:
       if address.ip in watchlist:
          return True
    
    return False


def load_watchlist():
    try:
        with open("watchlist.json", "r", encoding="utf-8") as file:
             data = json.load(file)
     
        return data["ips"]
    
    except FileNotFoundError:
        raise SystemExit("Watchlist file not found")
    except json.JSONDecodeError:
        raise SystemExit("Invalid watchlist JSON")

def write_log(data):
    with open("data.jsonl", "a", encoding="utf-8") as file:
         file.write(json.dumps(data, ensure_ascii=False) + "\n")

def main():

    try:
        previous = set()
        watchlist = load_watchlist()
        print("Running. Press Ctrl+C to stop.")
        while True:
            connections = psutil.net_connections(kind='inet')
            current = set()




            for connection in connections:
                connection_key = (connection.pid,connection.laddr,connection.raddr,connection.family,connection.type)
                current.add(connection_key)
    
                if connection_key in previous:
                    continue




                utc_now = datetime.now(timezone.utc).isoformat()

                pid = connection.pid
                process_name = get_process_name(pid)
                print(f"PID: {pid} | Process: {process_name}")

                print(f"Local: {format_address(connection.laddr)}")
                print(f"Remote: {format_address(connection.raddr)}")

                ioc_match = check_ioc(connection.raddr, watchlist)

                if ioc_match:
                        print("ALERT! IOC Match!")

                print(f"status: {connection.status}")
                

                connections_json = {
                "pid": pid,
                "local": connection.laddr,
                "remote": connection.raddr,
                "status": connection.status,
                "process": process_name,
                "ioc_match": ioc_match,
                "timestamp": utc_now
                }

                write_log(connections_json)


            previous = current


            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopped")


if __name__ == "__main__":
    main()
