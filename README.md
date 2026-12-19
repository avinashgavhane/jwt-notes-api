# JWT-Protected Notes API

A RESTful Notes API secured with JSON Web Token (`jsonwebtoken`) authentication middleware so only authenticated users can access and manage their notes.

## Setup
1. Copy `.env.example` to `.env` and set `JWT_SECRET`.
2. Install dependencies: `npm install`
3. Start server: `npm start`

## Endpoints
- `POST /auth/register` — Register a new user
- `POST /auth/login` — Login and receive a Bearer JWT token
- `GET /notes` — Get all notes (Requires `Authorization: Bearer <token>`)
- `POST /notes` — Create a note (Requires `Authorization: Bearer <token>`)
- `PUT /notes/:id` — Update a note (Requires `Authorization: Bearer <token>`)
- `DELETE /notes/:id` — Delete a note (Requires `Authorization: Bearer <token>`)
