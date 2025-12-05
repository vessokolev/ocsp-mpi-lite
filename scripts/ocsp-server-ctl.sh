#!/bin/bash
# OCSP Server Control Script
# Manages the OCSP server systemd user service

set -e

SERVICE_NAME="ocsp-mpi-lite"

case "${1:-}" in
    start)
        echo "Starting OCSP server..."
        systemctl --user start "$SERVICE_NAME"
        sleep 2
        systemctl --user status "$SERVICE_NAME" --no-pager -l | head -15
        ;;
    stop)
        echo "Stopping OCSP server..."
        systemctl --user stop "$SERVICE_NAME"
        echo "Server stopped."
        ;;
    restart)
        echo "Restarting OCSP server..."
        systemctl --user restart "$SERVICE_NAME"
        sleep 2
        systemctl --user status "$SERVICE_NAME" --no-pager -l | head -15
        ;;
    status)
        systemctl --user status "$SERVICE_NAME" --no-pager -l
        ;;
    logs)
        journalctl --user -u "$SERVICE_NAME" -f
        ;;
    enable)
        echo "Enabling OCSP server to start on boot..."
        systemctl --user enable "$SERVICE_NAME"
        echo "Service enabled."
        ;;
    disable)
        echo "Disabling OCSP server from starting on boot..."
        systemctl --user disable "$SERVICE_NAME"
        echo "Service disabled."
        ;;
    reload)
        echo "Reloading systemd configuration..."
        systemctl --user daemon-reload
        echo "Configuration reloaded."
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|logs|enable|disable|reload}"
        echo ""
        echo "Commands:"
        echo "  start    - Start the OCSP server"
        echo "  stop     - Stop the OCSP server"
        echo "  restart  - Restart the OCSP server"
        echo "  status   - Show service status"
        echo "  logs     - Follow service logs (Ctrl+C to exit)"
        echo "  enable   - Enable service to start on boot"
        echo "  disable  - Disable service from starting on boot"
        echo "  reload   - Reload systemd configuration"
        exit 1
        ;;
esac

