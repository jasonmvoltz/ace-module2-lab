/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import dns from 'node:dns'
import net from 'node:net'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIp (ip: string): boolean {
  if (!net.isIP(ip)) {
    return true
  }

  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) return true

    // 127.0.0.0/8 (Loopback)
    if (parts[0] === 127) return true

    // 10.0.0.0/8 (Private)
    if (parts[0] === 10) return true

    // 172.16.0.0/12 (Private)
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true

    // 192.168.0.0/16 (Private)
    if (parts[0] === 192 && parts[1] === 168) return true

    // 169.254.0.0/16 (Link-local)
    if (parts[0] === 169 && parts[1] === 254) return true

    // 0.0.0.0/8 (Current network / broadcast)
    if (parts[0] === 0) return true

    // 224.0.0.0/4 (Multicast)
    if (parts[0] >= 224 && parts[0] <= 239) return true

    // 255.255.255.255 (Broadcast)
    if (parts[0] === 255) return true

    return false
  }

  if (net.isIPv6(ip)) {
    const canonical = ip.toLowerCase().trim()

    // Loopback ::1
    if (canonical === '::1' || canonical === '0:0:0:0:0:0:0:1') return true

    // Unspecified ::
    if (canonical === '::' || canonical === '0:0:0:0:0:0:0:0') return true

    // Unique Local (fc00::/7) -> fc00 to fdff
    if (canonical.startsWith('fc') || canonical.startsWith('fd')) return true

    // Link-local (fe80::/10) -> fe80 to febf
    if (canonical.startsWith('fe8') || canonical.startsWith('fe9') || canonical.startsWith('fea') || canonical.startsWith('feb')) return true

    // Multicast (ff00::/8)
    if (canonical.startsWith('ff')) return true

    // IPv4-mapped IPv6 (::ffff:192.168.1.1)
    if (canonical.startsWith('::ffff:')) {
      const ipv4Part = ip.substring(7)
      return isPrivateIp(ipv4Part)
    }

    return false
  }

  return true
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        let parsedUrl: URL
        try {
          parsedUrl = new URL(url)
        } catch {
          next(new Error('Invalid URL format'))
          return
        }

        if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
          next(new Error('Only HTTP and HTTPS protocols are allowed'))
          return
        }

        const hostname = parsedUrl.hostname.trim()
        if (!hostname) {
          next(new Error('Invalid hostname'))
          return
        }

        let isSafe = true
        if (net.isIP(hostname)) {
          if (isPrivateIp(hostname)) {
            isSafe = false
          }
        } else {
          try {
            const addresses = await dns.promises.lookup(hostname, { all: true })
            for (const addr of addresses) {
              if (isPrivateIp(addr.address)) {
                isSafe = false
                break
              }
            }
          } catch (error) {
            isSafe = false
          }
        }

        if (!isSafe) {
          next(new Error('Access to private or local network resources is forbidden'))
          return
        }

        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
