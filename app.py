from gold import app as application
import os

if __name__ == '__main__':
    # Railway requires the app to bind to the dynamic PORT variable
    port = int(os.environ.get("PORT", 5001))
    application.run(host='0.0.0.0', port=port)